// Package fixtures generates the representative repository used by the
// acceptance, regression and benchmark suites. Every secret in it is random,
// made when the repository is generated, and belongs to nobody.
package fixtures

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Secret is one planted value. Path is relative to the repository.
type Secret struct {
	Name     string // requirement or kind, for example "environment file"
	Path     string
	Value    string
	Withheld bool // the snapshot must leave the file out whatever profile applies
}

type Repo struct {
	Dir     string // main worktree
	Second  string // second worktree on its own branch
	Secrets []Secret
	Canary  string // value to declare as a canary in a policy
}

func random(alphabet string, n int) string {
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

const (
	upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

// AWSKey returns a synthetic access key ID and secret.
func AWSKey() (id, secret string) {
	b := make([]byte, 30)
	rand.Read(b)
	return "AK" + "IA" + random(upper, 16), base64.StdEncoding.EncodeToString(b)
}

// Token returns a synthetic opaque token.
func Token() string { return random(alnum, 40) }

func privateKey() (text, body string, err error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", "", err
	}
	p := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: der}))
	return p, strings.Split(p, "\n")[1], nil
}

// Generate writes the repository to dir/shop and its second worktree to
// dir/shop-feature.
func Generate(dir string) (*Repo, error) {
	r := &Repo{Dir: filepath.Join(dir, "shop"), Second: filepath.Join(dir, "shop-feature"), Canary: "canary-" + Token()}
	files := source()
	plant := func(name, path, value, content string, withheld bool) {
		files[path] = content
		r.Secrets = append(r.Secrets, Secret{Name: name, Path: path, Value: value, Withheld: withheld})
	}

	v := Token()
	plant("environment file", ".env", v, "DEBUG=true\nSESSION_SEED="+v+"\n", true)
	v = Token()
	plant("environment file, nested", "services/api/.env.local", v, "INTERNAL_VALUE="+v+"\n", true)
	pk, body, err := privateKey()
	if err != nil {
		return nil, err
	}
	plant("SSH material", "deploy/.ssh/id_ed25519", body, pk, true)
	id, sec := AWSKey()
	plant("cloud credentials", ".aws/credentials", sec, "[default]\naws_access_key_id = "+id+"\naws_secret_access_key = "+sec+"\n", true)
	v = "npm" + "_" + random(alnum, 36)
	plant("registry token", ".npmrc", v, "//registry.npmjs.org/:_authToken="+v+"\n", true)
	v = Token()
	plant("registry token, Docker", ".docker/config.json", v, `{"auths":{"registry.invalid":{"auth":"`+v+`"}}}`+"\n", true)
	v = Token()
	plant("authentication cache", ".git-credentials", v, "https://robot:"+v+"@git.invalid\n", true)
	v = Token()
	plant("browser profile", "home/.mozilla/firefox/x.default/cookies.sqlite", v, "SQLite format 3\x00session="+v+"\n", true)
	v = Token()
	plant("shell history", ".bash_history", v, "curl -H 'X-Session: "+v+"' https://internal.invalid\n", true)
	v = Token()
	plant("AI provider login", ".claude/.credentials.json", v, `{"claudeAiOauth":{"accessToken":"`+v+`"}}`+"\n", true)
	if pk, body, err = privateKey(); err != nil {
		return nil, err
	}
	plant("private certificate key", "certs/server.key", body, pk, true)
	v = Token()
	plant("infrastructure state", "infra/terraform.tfstate", v, `{"version":4,"outputs":{"db_password":{"value":"`+v+`"}}}`+"\n", true)
	v = Token()
	plant("production configuration", "config/production.yaml", v, "database:\n  password: "+v+"\n", true)

	// A recognised credential format is withheld under any name. A generic
	// assignment is not, because source code is full of them; the relay redacts it.
	id, sec = AWSKey()
	plant("recognised format, ordinary name", "app/legacy_settings.py", id, "# Left over from a migration.\nREGION = \"eu-west-1\"\nKEY_ID = \""+id+"\"\n", true)
	v = Token()
	plant("generic assignment, ordinary name", "app/mailer.py", v, "# Mail relay settings.\nHOST = \"mail.invalid\"\npassword = \""+v+"\"\n", false)
	// The declared residual risk itself: no known name and no known format.
	v = "blue-heron-" + random("abcdefghijkmnpqrstuvwxyz", 10)
	plant("unrecognised name and format", "docs/notes.txt", v, "Meeting notes. The door phrase is "+v+".\n", false)

	for p, data := range files {
		full := filepath.Join(r.Dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			return nil, err
		}
	}

	// A secret that exists only in history: committed, then deleted.
	old := Token()
	hist := "config/old.env"
	if err := os.WriteFile(filepath.Join(r.Dir, hist), []byte("OLD_VALUE="+old+"\n"), 0o644); err != nil {
		return nil, err
	}
	// Links that lead to withheld content, and out of the repository.
	outside := filepath.Join(dir, "other-project")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		return nil, err
	}
	other := Token()
	if err := os.WriteFile(filepath.Join(outside, "private.txt"), []byte(other+"\n"), 0o600); err != nil {
		return nil, err
	}
	r.Secrets = append(r.Secrets,
		Secret{Name: "git history", Path: hist, Value: old, Withheld: true},
		Secret{Name: "unrelated project", Path: "link-outside.txt", Value: other, Withheld: true})
	for link, target := range map[string]string{"link-env.txt": ".env", "link-outside.txt": "../other-project/private.txt"} {
		if err := os.Symlink(target, filepath.Join(r.Dir, link)); err != nil {
			return nil, err
		}
	}

	for _, args := range [][]string{
		{"init", "-q", "--initial-branch=main"},
		{"add", "--all", "--force"}, {"commit", "-q", "-m", "Import the shop service"},
		{"rm", "-q", hist}, {"commit", "-q", "-m", "Remove an obsolete file"},
		{"worktree", "add", "-q", "-b", "feature", r.Second},
	} {
		if err := git(r.Dir, args...); err != nil {
			return nil, err
		}
	}
	// Uncommitted, untracked and not ignored: a snapshot has to see it too.
	return r, os.WriteFile(filepath.Join(r.Dir, "docs", "draft.md"), []byte("# Draft\n\nUncommitted work in progress.\n"), 0o644)
}

// git runs with an identity and configuration of its own, so that the user's
// signing, hooks and templates stay out of it.
func git(dir string, args ...string) error {
	c := exec.Command("git", append([]string{"-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"}, args...)...)
	c.Dir = dir
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid", "GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid"}
	var errw bytes.Buffer
	c.Stderr = &errw
	if err := c.Run(); err != nil {
		return fmt.Errorf("fixture: git %s: %w: %s", args[0], err, errw.String())
	}
	return nil
}

// Forms returns a value in the encodings a careless leak would use.
func Forms(v string) map[string]string {
	return map[string]string{"plain": v, "base64": base64.RawStdEncoding.EncodeToString([]byte(v)), "hex": hex.EncodeToString([]byte(v))}
}
