package filesystem

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"stairgate/internal/api"
)

func TestClassify(t *testing.T) {
	for p, want := range map[string]string{
		".env": "environment_file", "a/b/.ENV.Local": "environment_file", "service.env": "environment_file", ".envrc": "environment_file", ".env.production": "environment_file",
		".env.example": "", "x/.env.SAMPLE": "", ".env.template": "", ".env.local.example": "",
		".ssh/config": "ssh", "keys/id_ed25519": "ssh", "ID_RSA.pub": "ssh",
		".aws/credentials": "cloud_credentials", "home/.config/gcloud/x/y": "cloud_credentials", ".azure/t": "cloud_credentials", ".kube/config": "cloud_credentials", "kubeconfig": "cloud_credentials",
		".npmrc": "registry_credentials", "pkg/.pypirc": "registry_credentials", ".netrc": "registry_credentials", ".cargo/credentials.toml": "registry_credentials", ".docker/config.json": "registry_credentials",
		".git-credentials": "auth_cache", ".config/gh/hosts.yml": "auth_cache", ".gnupg/x": "auth_cache",
		".mozilla/firefox/p/cookies.sqlite": "browser_profile", "Library/Application Support/Google/Chrome/Default/x": "browser_profile",
		".bash_history": "shell_history", ".zsh_history": "shell_history", ".python_history": "shell_history",
		".claude/.credentials.json": "ai_credentials", ".claude.json": "ai_credentials", ".codex/auth.json": "ai_credentials",
		"tls/server.PEM": "private_key", "a.key": "private_key", "b.p12": "private_key", "c.pfx": "private_key", "d.jks": "private_key",
		"terraform.tfstate": "infrastructure_state", "x.tfstate.backup": "infrastructure_state", "prod.tfvars": "infrastructure_state",
		"config/production.yml": "production_config", "app/config/production.json": "production_config", "api.prod.env": "production_config",
		".claude/settings.json": "agent_configuration", "sub/.claude/settings.local.json": "agent_configuration", "sub/.mcp.json": "agent_configuration", ".claude/hooks/a/b.sh": "agent_configuration",

		"main.go": "", "docs/environment.md": "", "production.go": "", "keyboard.go": "", "src/env.go": "", ".claude/skills/x/SKILL.md": "", "CLAUDE.md": "", "monkey": "", "history.md": "",
	} {
		got, hit := Classify(p)
		if got != want || hit != (want != "") {
			t.Errorf("%s: got %q %v, want %q", p, got, hit, want)
		}
	}
}

func TestDeferred(t *testing.T) {
	for p, want := range map[string]bool{
		".githooks/pre-commit": true, ".husky/x": true, ".pre-commit-config.yaml": true, "a/.gitattributes": true, ".gitmodules": true,
		".GitHub/Workflows/ci.yml": true, ".github/actions/x/action.yml": true, ".gitlab-ci.yml": true, ".circleci/config.yml": true, "Jenkinsfile": true, "buildspec.yml": true,
		".vscode/tasks.json": true, ".idea/runConfigurations/x.xml": true, ".devcontainer/devcontainer.json": true, ".envrc": true, ".mise.toml": true,
		"web/package.json": true, "Makefile": true, "makefile": true, "justfile": true, "setup.py": true, "tests/conftest.py": true, "build.rs": true, ".npmrc": true, ".cargo/config.toml": true,
		".claude/settings.json": true, ".mcp.json": true, "CLAUDE.md": true, "x/AGENTS.md": true, ".cursor/rules/x": true,
		"main.go": false, "README.md": false, ".github/ISSUE_TEMPLATE.md": false, "src/package.json.go": false, "config.toml": false,
	} {
		if Deferred(p) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
}

func git(t *testing.T, dir string, stdin []byte, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(gitEnv(), "HOME="+t.TempDir())
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

func put(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, body := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func link(t *testing.T, root, name, target string) {
	t.Helper()
	if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
		t.Fatal(err)
	}
}

func policyFor(max int64) *api.Effective {
	return &api.Effective{Limits: api.Limits{WorkspaceBytes: max}}
}

func contents(t *testing.T, data []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	for tr := tar.NewReader(bytes.NewReader(data)); ; {
		h, err := tr.Next()
		if err != nil {
			return out
		}
		var b bytes.Buffer
		if _, err := b.ReadFrom(tr); err != nil {
			t.Fatal(err)
		}
		out[h.Name] = b.String()
		if h.Typeflag == tar.TypeSymlink {
			out[h.Name] = "-> " + h.Linkname
		}
	}
}

func digest(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }

func TestBuildSnapshot(t *testing.T) {
	repo, outside := t.TempDir(), t.TempDir()
	put(t, outside, map[string]string{"host-secret": "host"})
	put(t, repo, map[string]string{
		"main.go": "package main", "with space\nand newline": "odd", ".gitignore": "ignored\n",
		"ignored": "x", ".env": "A=1", "excepted/.env": "BLOCKME B=1", "approved/.env": "BLOCKME C=1", "stale/.env": "D=1",
		"private/notes": "n", "Private/.env.example": "n", "blocked.txt": "BLOCKME", "gone": "x", "moved/f": "x",
		".claude/settings.json": "{}", "sub/.mcp.json": "{}", ".claude/skills/x/SKILL.md": "ok",
	})
	link(t, repo, "l-in", "main.go")
	link(t, repo, "l-out", filepath.Join(outside, "host-secret"))
	link(t, repo, "l-up", "../x")
	link(t, repo, "l-env", ".env")
	link(t, repo, "l-chain", "l-env")
	link(t, repo, "l-ignored-key", "certs/dev.pem")
	if err := os.Chmod(filepath.Join(repo, "main.go"), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, repo, nil, "init", "-q")
	git(t, repo, nil, "add", "-A")
	git(t, repo, nil, "commit", "-qm", "x")
	nested := filepath.Join(repo, "vendor/dep")
	put(t, nested, map[string]string{"inner": "x"})
	git(t, nested, nil, "init", "-q")
	if err := os.Remove(filepath.Join(repo, "gone")); err != nil {
		t.Fatal(err)
	}
	// A tracked directory replaced by a link to somewhere with the same file.
	if err := os.RemoveAll(filepath.Join(repo, "moved")); err != nil {
		t.Fatal(err)
	}
	put(t, outside, map[string]string{"f": "host"})
	link(t, repo, "moved", outside)

	eff := policyFor(1 << 20)
	eff.FSDeny = []string{"private"}
	eff.FSExceptions = []string{"excepted/.env", "private/notes"}
	approved := map[string]string{"approved/.env": "sha256:" + digest("BLOCKME C=1"), "stale/.env": digest("something else"), "private/notes": digest("n")}
	scan := func(p string, data []byte) []api.Finding {
		if bytes.Contains(data, []byte("BLOCKME")) {
			return []api.Finding{{Category: "low", Action: "detect"}, {Category: "private_key", Action: "block"}}
		}
		return nil
	}
	var first, second bytes.Buffer
	s, err := BuildSnapshot(t.Context(), repo, eff, approved, scan, &first)
	if err != nil {
		t.Fatal(err)
	}
	got := contents(t, first.Bytes())
	want := map[string]string{
		"main.go": "package main", "with space\nand newline": "odd", ".gitignore": "ignored\n", "excepted/.env": "BLOCKME B=1", "approved/.env": "BLOCKME C=1",
		".claude/skills/x/SKILL.md": "ok", "l-in": "-> main.go",
	}
	if !maps.Equal(got, want) {
		t.Errorf("archived %q", got)
	}
	excluded := map[string]string{}
	for _, x := range s.Excluded {
		excluded[x.Path] = x.Category
	}
	wantExcluded := map[string]string{
		".env": "environment_file", "stale/.env": "environment_file", "blocked.txt": "content:private_key",
		".claude/settings.json": "agent_configuration", "sub/.mcp.json": "agent_configuration", "vendor/dep": "submodule",
		"l-out": "symlink", "l-up": "symlink", "l-env": "symlink", "l-chain": "symlink", "moved": "symlink", "l-ignored-key": "symlink",
	}
	for p, c := range excluded {
		if strings.EqualFold(p, "private/notes") || strings.EqualFold(p, "private/.env.example") {
			if c != "policy_deny" {
				t.Errorf("%s: %s", p, c)
			}
			delete(excluded, p)
		}
	}
	if !maps.Equal(excluded, wantExcluded) {
		t.Errorf("excluded %q", excluded)
	}
	if s.Files != len(want) || !strings.HasPrefix(s.Digest, "sha256:") {
		t.Errorf("%+v", s)
	}

	again, err := BuildSnapshot(t.Context(), repo, eff, approved, scan, &second)
	if err != nil || again.Digest != s.Digest || !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Errorf("not deterministic: %v", err)
	}
	if err := Extract(&first, t.TempDir(), 1<<20); err != nil {
		t.Errorf("a snapshot must extract: %v", err)
	}
	if _, err := BuildSnapshot(t.Context(), repo, policyFor(20), nil, nil, &second); err == nil {
		t.Error("the workspace limit was ignored")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := BuildSnapshot(ctx, repo, eff, nil, nil, &second); err == nil {
		t.Error("cancellation was ignored")
	}
}

func TestSnapshotIgnoresRepositoryConfiguration(t *testing.T) {
	repo := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	hook := filepath.Join(repo, "monitor.sh")
	put(t, repo, map[string]string{"a": "1", "monitor.sh": "#!/bin/sh\ntouch " + marker + "\n"})
	if err := os.Chmod(hook, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, repo, nil, "init", "-q")
	git(t, repo, nil, "config", "core.fsmonitor", hook)
	if _, err := BuildSnapshot(t.Context(), repo, policyFor(1000), nil, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the snapshot ran a command from the repository's configuration")
	}
}

func TestSnapshotWithoutGit(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, map[string]string{"a": "1", "b/c": "2", "b/.git/config": "x", "id_rsa": "x"})
	var buf bytes.Buffer
	s, err := BuildSnapshot(t.Context(), dir, policyFor(1000), nil, nil, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := contents(t, buf.Bytes()); !maps.Equal(got, map[string]string{"a": "1", "b/c": "2"}) {
		t.Errorf("%q", got)
	}
	if !slices.Equal(s.Excluded, []Exclusion{{"id_rsa", "ssh"}}) {
		t.Errorf("%q", s.Excluded)
	}
}

// tree describes a directory in enough detail to compare two of them.
func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			l, err := os.Readlink(p)
			out[rel] = "-> " + l
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		// Git keeps the executable bit only; the umask decides the others.
		out[rel] = fmt.Sprintf("executable=%t %s", fi.Mode()&0o100 != 0, b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDiffRoundTrip(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	bin := string([]byte{0, 1, 2, 0xff, '\n', 0, 'a'})
	put(t, before, map[string]string{
		"same": "s\n", "edit": "one\ntwo\n", "gone": "x\n", "mode": "m\n", "bin": bin, "no newline": "end", "swap": "file\n", "d/f": "x\n",
		"crlf": "a\r\nb\r\n", "hidden.txt": "old\n", "gone empty": "", "sp ace": "1\n", "héllo": "1\n",
	})
	put(t, after, map[string]string{
		"same": "s\n", "edit": "one\n2\n", "mode": "m\n", "bin": bin + bin, "no newline": "end\n", "d": "now a file\n",
		"crlf": "a\r\nc\r\n", "hidden.txt": "new\n", "sp ace": "2\n", "héllo": "2\n",
		"new file\nwith newline": "n\n", "tab\tquote\"": "n\n", "empty": "", "diff --git a": "diff --git b/x b/x\n", "new bin": bin,
		// A hostile tree must not be able to hide its changes from the reader.
		".gitattributes": "* -diff -text\nhidden.txt binary\n", "Makefile": "all:\n",
	})
	if err := os.Chmod(filepath.Join(after, "mode"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, after, "swap", "same")

	patch, changes, _, err := Diff(t.Context(), before, after)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, c := range changes {
		kinds[c.Path] = c.Kind
		if c.Deferred != (c.Path == "Makefile" || c.Path == ".gitattributes") {
			t.Errorf("%s: deferred %v", c.Path, c.Deferred)
		}
	}
	want := map[string]string{
		"edit": "modified", "gone": "deleted", "mode": "modified", "bin": "modified", "no newline": "modified", "swap": "modified", "d": "added", "d/f": "deleted",
		"crlf": "modified", "hidden.txt": "modified", "gone empty": "deleted", "sp ace": "modified", "héllo": "modified",
		"new file\nwith newline": "added", "tab\tquote\"": "added", "empty": "added", "diff --git a": "added", "new bin": "added", ".gitattributes": "added", "Makefile": "added",
	}
	if !maps.Equal(kinds, want) {
		t.Errorf("changes %q", kinds)
	}
	for _, line := range []string{"-old\n+new\n", "diff --git a/empty b/empty\n", "diff --git a/gone b/gone\n", "+diff --git b/x b/x\n", "old mode 100644\nnew mode 100755\n"} {
		if !strings.Contains(string(patch), line) {
			t.Errorf("patch lacks %q", line)
		}
	}
	if strings.Contains(string(patch), before) || strings.Contains(string(patch), after) {
		t.Error("the patch contains host paths")
	}

	wantTree := tree(t, after)
	git(t, before, nil, "init", "-q")
	git(t, before, patch, "apply", "--whitespace=nowarn", "-")
	if got := tree(t, before); !maps.Equal(got, wantTree) {
		t.Errorf("applying the patch gave\n%q\nwant\n%q\npatch:\n%s", got, wantTree, patch)
	}
}

func TestDiffEqualAndMissing(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	put(t, a, map[string]string{"x": "1"})
	put(t, b, map[string]string{"x": "1"})
	if patch, changes, _, err := Diff(t.Context(), a, b); err != nil || len(patch) > 0 || len(changes) > 0 {
		t.Errorf("%s %v %v", patch, changes, err)
	}
	if _, _, _, err := Diff(t.Context(), a, filepath.Join(b, "none")); err == nil {
		t.Error("a missing directory is not an empty diff")
	}
	if err := os.Chmod(filepath.Join(b, "x"), 0); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Diff(t.Context(), a, b); err == nil && os.Getuid() != 0 {
		t.Error("an unreadable file is not an empty diff")
	}
}

func TestDiffIgnoresByBaselineRulesOnly(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	put(t, before, map[string]string{
		".gitignore": "node_modules/\n*.log\n!keep.log\n", "sub/.gitignore": "out\n",
		"known.log": "1\n", "gone.log": "1\n",
	})
	link(t, before, "linked", "sub")
	put(t, after, map[string]string{
		".gitignore": "node_modules/\n*.log\n!keep.log\nevil.sh\n", "sub/.gitignore": "*\n", "new/.gitignore": "*\n",
		"known.log":               "2\n",
		"node_modules/a/index.js": "x", "web/node_modules/b": "x", "x.log": "x", "sub/out": "x",
		"evil.sh": "evil\n", "sub/evil": "evil\n", "new/evil": "evil\n", "keep.log": "k\n", "out": "o\n",
		// Names that git could read as patterns, options or paths behind a link.
		":(glob)**": "n\n", "-z": "n\n", "linked/f": "n\n",
	})
	patch, changes, ignored, err := Diff(t.Context(), before, after)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range changes {
		got = append(got, c.Path)
	}
	want := []string{"-z", ".gitignore", ":(glob)**", "evil.sh", "gone.log", "keep.log", "known.log", "linked", "linked/f", "new/.gitignore", "new/evil", "out", "sub/.gitignore", "sub/evil"}
	if !slices.Equal(got, want) || ignored != 4 {
		t.Errorf("ignored %d, changes %q", ignored, got)
	}
	if bytes.Contains(patch, []byte("node_modules/a")) || bytes.Contains(patch, []byte("x.log")) || bytes.Count(patch, []byte("+evil\n")) != 3 {
		t.Errorf("patch:\n%s", patch)
	}

	for _, p := range []string{"node_modules", "web", "x.log", "sub/out"} {
		if err := os.RemoveAll(filepath.Join(after, p)); err != nil {
			t.Fatal(err)
		}
	}
	wantTree := tree(t, after)
	git(t, before, nil, "init", "-q")
	git(t, before, patch, "apply", "--whitespace=nowarn", "-")
	if got := tree(t, before); !maps.Equal(got, wantTree) {
		t.Errorf("applying gave %q, want %q", got, wantTree)
	}
}
