package filesystem

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

type Change struct {
	Path, Kind string // Kind is added, modified or deleted
	Deferred   bool   // see Deferred
}

// Diff compares two plain directories and returns a patch that `git apply`
// accepts at the repository root. Nothing in either tree is executed, and no
// attribute file in them can hide a change or alter how it is shown.
//
// New files that the .gitignore files in before cover are only counted. Rules
// in after never count, because the agent could have written them.
func Diff(ctx context.Context, before, after string) (patch []byte, changes []Change, ignored int, err error) {
	tmp, err := os.MkdirTemp("", "stairgate-diff-")
	if err != nil {
		return nil, nil, 0, fmt.Errorf("diff: %w", err)
	}
	defer os.RemoveAll(tmp)
	// Comparing directories named a and b yields the usual prefixes.
	for name, dir := range map[string]string{"a": before, "b": after} {
		abs, err := filepath.Abs(dir)
		if err == nil {
			var fi os.FileInfo
			if fi, err = os.Stat(abs); err == nil && !fi.IsDir() {
				err = errors.New("not a directory")
			}
		}
		if err == nil {
			err = os.Symlink(abs, filepath.Join(tmp, name))
		}
		if err != nil {
			return nil, nil, 0, fmt.Errorf("diff: %w", err)
		}
	}
	// An empty repository whose info/attributes outranks any .gitattributes.
	gitDir := filepath.Join(tmp, "git")
	for _, d := range []string{"objects", "refs", "info"} {
		if err := os.MkdirAll(filepath.Join(gitDir, d), 0o700); err != nil {
			return nil, nil, 0, fmt.Errorf("diff: %w", err)
		}
	}
	for name, body := range map[string]string{
		"HEAD":            "ref: refs/heads/none\n",
		"config":          "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
		"info/attributes": "* !diff !text !eol !crlf !ident !filter !working-tree-encoding !whitespace\n",
	} {
		if err := os.WriteFile(filepath.Join(gitDir, name), []byte(body), 0o600); err != nil {
			return nil, nil, 0, fmt.Errorf("diff: %w", err)
		}
	}

	env := append(gitEnv(), "HOME="+tmp, "GIT_DIR="+gitDir)

	names, err := noIndex(ctx, tmp, env, "--name-status", "-z")
	if err != nil {
		return nil, nil, 0, err
	}
	if len(names) == 0 {
		return nil, nil, 0, nil
	}
	if changes, err = parseNameStatus(string(names)); err != nil {
		return nil, nil, 0, err
	}
	hidden, err := baselineIgnored(ctx, before, filepath.Join(tmp, "ignore"), env, changes)
	if err != nil {
		return nil, nil, 0, err
	}
	changes = slices.DeleteFunc(changes, func(c Change) bool { return hidden[c.Path] })
	if len(changes) == 0 {
		return nil, nil, len(hidden), nil
	}

	// The patch is made from the reported changes and nothing else.
	view := filepath.Join(tmp, "view")
	for _, c := range changes {
		if c.Kind != "added" {
			err = stage(filepath.Join(before, c.Path), filepath.Join(view, "a", c.Path))
		}
		if err == nil && c.Kind != "deleted" {
			err = stage(filepath.Join(after, c.Path), filepath.Join(view, "b", c.Path))
		}
		if err != nil {
			return nil, nil, 0, fmt.Errorf("diff: %w", err)
		}
	}
	for _, side := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(view, side), 0o700); err != nil {
			return nil, nil, 0, fmt.Errorf("diff: %w", err)
		}
	}
	if patch, err = noIndex(ctx, view, env, "--binary", "--full-index", "--unified=3"); err != nil {
		return nil, nil, 0, err
	}
	return standardHeaders(patch), changes, len(hidden), nil
}

// noIndex compares the directories a and b below dir.
func noIndex(ctx context.Context, dir string, env []string, format ...string) ([]byte, error) {
	args := append([]string{"-c", "core.quotePath=true", "-c", "core.attributesFile=/dev/null", "-c", "core.fileMode=true", "-c", "core.symlinks=true",
		"diff", "--no-index", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--no-prefix"}, format...)
	return runGit(ctx, dir, env, nil, append(args, "--", "a/", "b/")...)
}

// runGit accepts exit status 1, which means "differs" or "no match". Git also
// uses it after some read errors, so any complaint on stderr is fatal.
func runGit(ctx context.Context, dir string, env []string, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, env, stdin
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		err = nil
	}
	if err == nil && stderr.Len() > 0 {
		err = errors.New("git reported a problem")
	}
	if err != nil {
		return nil, fmt.Errorf("diff: %w: %.500s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out.Bytes(), nil
}

// baselineIgnored returns the added paths that the ignore files in before
// cover. Git sees a copy of those files only, in rules, so that nothing else
// in either tree affects the answer.
func baselineIgnored(ctx context.Context, before, rules string, env []string, changes []Change) (map[string]bool, error) {
	var added bytes.Buffer
	for _, c := range changes {
		if c.Kind == "added" {
			added.WriteString("./" + c.Path + "\x00") // a leading ":" would be pathspec syntax
		}
	}
	if added.Len() == 0 {
		return nil, nil
	}
	if err := os.Mkdir(rules, 0o700); err != nil {
		return nil, fmt.Errorf("diff: %w", err)
	}
	err := filepath.WalkDir(before, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != ".gitignore" || !d.Type().IsRegular() {
			return err
		}
		rel, err := filepath.Rel(before, p)
		if err != nil {
			return err
		}
		return stage(p, filepath.Join(rules, rel))
	})
	if err != nil {
		return nil, fmt.Errorf("diff: %w", err)
	}
	env = append(slices.Clone(env), "GIT_WORK_TREE="+rules)
	out, err := runGit(ctx, rules, env, &added, "-c", "core.bare=false", "-c", "core.excludesFile=/dev/null", "check-ignore", "--no-index", "--stdin", "-z")
	if err != nil {
		return nil, err
	}
	hidden := map[string]bool{}
	for p := range strings.SplitSeq(string(out), "\x00") {
		if p, ok := strings.CutPrefix(p, "./"); ok {
			hidden[p] = true
		}
	}
	return hidden, nil
}

// stage makes src appear at dst, without following src if it is a symlink.
func stage(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	}
	if os.Link(src, dst) == nil {
		return nil
	}
	in, err := os.Open(src) // another filesystem
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fi.Mode().Perm()|0o200)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

// standardHeaders restores the a/ and b/ pair in headers of added and deleted
// files, where git repeats the one side that exists. No line of file content
// in a patch starts with "diff --git".
func standardHeaders(patch []byte) []byte {
	const start = "diff --git "
	for off := 0; off < len(patch); {
		line := patch[off:]
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			line = line[:i+1]
		}
		off += len(line)
		names, ok := bytes.CutPrefix(bytes.TrimSuffix(line, []byte("\n")), []byte(start))
		half := len(names) / 2
		if !ok || len(names)%2 == 0 || !bytes.Equal(names[:half], names[half+1:]) {
			continue
		}
		quote := bytes.IndexByte(names, '/') - 1 // 1 if the names are quoted
		names[quote], names[half+1+quote] = 'a', 'b'
	}
	return patch
}

func parseNameStatus(s string) ([]Change, error) {
	fields := strings.Split(strings.TrimSuffix(s, "\x00"), "\x00")
	if len(fields)%2 != 0 {
		return nil, errors.New("diff: unexpected output from git")
	}
	var changes []Change
	for i := 0; i < len(fields); i += 2 {
		_, p, ok := strings.Cut(fields[i+1], "/")
		kind := map[string]string{"A": "added", "D": "deleted", "M": "modified", "T": "modified"}[fields[i]]
		if !ok || kind == "" {
			return nil, errors.New("diff: unexpected output from git")
		}
		changes = append(changes, Change{Path: p, Kind: kind, Deferred: Deferred(p)})
	}
	slices.SortFunc(changes, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	// A change of type can appear as a deletion plus an addition.
	out := changes[:0]
	for _, c := range changes {
		if n := len(out); n > 0 && out[n-1].Path == c.Path {
			out[n-1].Kind = "modified"
			continue
		}
		out = append(out, c)
	}
	return out, nil
}
