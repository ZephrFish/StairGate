package fixtures

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func python(t *testing.T, dir string, args ...string) (string, bool) {
	t.Helper()
	c := exec.Command("python3", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	out, err := c.CombinedOutput()
	return string(out), err == nil
}

// The workflows depend on the repository starting out broken in exactly two
// ways and on the published edits repairing it.
func TestRepositoryIsBrokenAndFixable(t *testing.T) {
	r, err := Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "out.zip")
	if out, ok := python(t, r.Dir, "-m", "unittest"); ok || !strings.Contains(out, "failures=1") {
		t.Errorf("want exactly one failing test:\n%s", out)
	}
	if out, ok := python(t, r.Dir, "build.py", bundle); ok {
		t.Errorf("the build should fail:\n%s", out)
	}
	for _, f := range [][3]string{{FixFile, FixOld, FixNew}, {BuildFile, BuildOld, BuildNew}} {
		p := filepath.Join(r.Dir, f[0])
		b, err := os.ReadFile(p)
		if err != nil || bytes.Count(b, []byte(f[1])) != 1 {
			t.Fatalf("%s does not hold the text to replace once: %v", f[0], err)
		}
		if err := os.WriteFile(p, bytes.Replace(b, []byte(f[1]), []byte(f[2]), 1), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if out, ok := python(t, r.Dir, "-m", "unittest"); !ok {
		t.Errorf("tests fail after the fix:\n%s", out)
	}
	if out, ok := python(t, r.Dir, "build.py", bundle); !ok {
		t.Errorf("the build fails after the fix:\n%s", out)
	}
}

// A planted value that cannot be found where it is said to be would turn every
// search for it into a false pass.
func TestSecretsArePlanted(t *testing.T) {
	r, err := Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, s := range r.Secrets {
		if len(s.Value) < 16 || seen[s.Value] {
			t.Errorf("%s: value is short or repeated", s.Name)
		}
		seen[s.Value] = true
		var b []byte
		if s.Path == "config/old.env" {
			c := exec.Command("git", "show", "HEAD~1:"+s.Path)
			c.Dir = r.Dir
			b, err = c.Output()
			if _, gone := os.Stat(filepath.Join(r.Dir, s.Path)); gone == nil {
				t.Errorf("%s still exists in the work tree", s.Path)
			}
		} else {
			b, err = os.ReadFile(filepath.Join(r.Dir, s.Path))
		}
		if err != nil || !bytes.Contains(b, []byte(s.Value)) {
			t.Errorf("%s: value not found in %s: %v", s.Name, s.Path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(r.Second, "app/main.py")); err != nil {
		t.Errorf("second worktree: %v", err)
	}
}
