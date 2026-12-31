package archive

import (
	"archive/tar"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

type entry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func reg(name, body string) entry {
	return entry{name: name, body: body, typ: tar.TypeReg, mode: 0o644}
}
func sym(name, link string) entry                  { return entry{name: name, link: link, typ: tar.TypeSymlink} }
func dir(name string) entry                        { return entry{name: name, typ: tar.TypeDir, mode: 0o755} }
func other(name string, t byte, link string) entry { return entry{name: name, typ: t, link: link} }

func pack(t *testing.T, entries ...entry) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Linkname: e.link, Typeflag: e.typ, Mode: e.mode, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestExtractRejects(t *testing.T) {
	for name, entries := range map[string][]entry{
		"absolute":              {reg("/etc/x", "x")},
		"parent":                {reg("../x", "x")},
		"inner parent":          {reg("a/../../x", "x")},
		"harmless parent":       {reg("a/../x", "x")},
		"hard link":             {reg("a", "x"), other("b", tar.TypeLink, "a")},
		"fifo":                  {other("p", tar.TypeFifo, "")},
		"device":                {other("d", tar.TypeChar, "")},
		"block device":          {other("d", tar.TypeBlock, "")},
		"absolute link":         {sym("l", "/etc/passwd")},
		"link to parent":        {sym("l", "..")},
		"deep link out":         {sym("a/b/l", "../../../x")},
		"write through link":    {sym("l", "."), reg("l/x", "x")},
		"file over file":        {reg("a", "1"), reg("a", "2")},
		"link over file":        {reg("a", "1"), sym("a", "b")},
		"link over link":        {sym("a", "b"), sym("a", "c")},
		"file below file":       {reg("a", "1"), reg("a/b", "2")},
		"loop":                  {sym("a", "b"), sym("b", "a")},
		"empty link target":     {sym("a", "")},
		"too large":             {reg("a", strings.Repeat("x", 60)), reg("b", strings.Repeat("x", 60))},
		"escape through a link": {sym("s/t/u/up", "../.."), sym("l", "s/t/u/up/../..")},
		"escape if created":     {sym("l", "missing/../../x")},
		"escape by letter case": {sym("a/up", ".."), sym("l", "A/UP/../x"), sym("m", "A/UP/A/UP/../x/../../..")},
	} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			dest := filepath.Join(base, "dest")
			if err := Extract(pack(t, entries...), dest, 100); err == nil {
				t.Fatal("accepted")
			}
			outside, err := os.ReadDir(base)
			if err != nil || len(outside) != 1 {
				t.Errorf("wrote outside the destination: %v %v", outside, err)
			}
			filepath.WalkDir(dest, func(p string, d fs.DirEntry, err error) error {
				if err == nil && d.Type()&fs.ModeSymlink != 0 {
					t.Errorf("symlink %s survived the error", p)
				}
				return nil
			})
		})
	}
	t.Run("garbage", func(t *testing.T) {
		if Extract(strings.NewReader(strings.Repeat("junk", 1000)), t.TempDir(), 100) == nil {
			t.Error("accepted")
		}
	})
	t.Run("truncated", func(t *testing.T) {
		b := pack(t, reg("a", strings.Repeat("x", 90)))
		b.Truncate(600)
		if Extract(b, t.TempDir(), 100) == nil {
			t.Error("accepted")
		}
	})
	t.Run("used destination", func(t *testing.T) {
		d := t.TempDir()
		if err := os.Symlink("/", filepath.Join(d, "x")); err != nil {
			t.Fatal(err)
		}
		if Extract(pack(t, reg("x/y", "x")), d, 100) == nil {
			t.Error("accepted")
		}
	})
}

func TestExtractAccepts(t *testing.T) {
	d := filepath.Join(t.TempDir(), "new")
	exec := reg("bin/run", "#!")
	exec.mode = 0o6755
	err := Extract(pack(t, dir("./"), dir("empty/"), reg("./sp ace\nnewline", "1"), exec,
		reg(".git/config", "hostile"), reg("sub/.GIT/hooks/x", "hostile"), reg("sub/.g\u200cit/x", "hostile"), reg("GIT~1/x", "hostile"),
		reg(".gitignore", "x"), sym("in", "bin/run"), sym("bin/up", "../.gitignore"), sym("dangling", "nowhere/x"), sym("self", ".")), d, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(d, p)
		got = append(got, rel)
		return nil
	})
	want := []string{".", ".gitignore", "bin", "bin/run", "bin/up", "dangling", "empty", "in", "self", "sp ace\nnewline"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	fi, err := os.Stat(filepath.Join(d, "bin/run"))
	if err != nil {
		t.Fatal(err)
	}
	// At most 0755, without the setuid and setgid bits. The umask may remove more.
	if fi.Mode()&^0o055 != 0o700 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestWrite(t *testing.T) {
	d := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(d, "locked/deep"), 0o755))
	must(os.MkdirAll(filepath.Join(d, ".git"), 0o755))
	must(os.WriteFile(filepath.Join(d, ".git/config"), nil, 0o644))
	must(os.WriteFile(filepath.Join(d, "locked/deep/f"), []byte("hidden"), 0))
	must(os.Chmod(filepath.Join(d, "locked"), 0))
	must(syscall.Mkfifo(filepath.Join(d, "pipe"), 0o644))
	must(os.Symlink("/etc/passwd", filepath.Join(d, "abs")))
	must(os.Symlink("../../x", filepath.Join(d, "out")))
	must(os.Symlink("locked/deep/f", filepath.Join(d, "ok")))

	var buf bytes.Buffer
	skipped, err := Write(d, &buf, 1000)
	must(err)
	if !slices.Equal(skipped, []string{"pipe", "abs", "out"}) {
		t.Errorf("skipped %q", skipped)
	}
	copied := t.TempDir()
	must(Extract(&buf, copied, 1000))
	if b, err := os.ReadFile(filepath.Join(copied, "ok")); err != nil || string(b) != "hidden" {
		t.Errorf("%q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(copied, ".git")); !errors.Is(err, fs.ErrNotExist) {
		t.Error(".git was exported")
	}

	sparse := filepath.Join(d, "sparse")
	must(os.WriteFile(sparse, nil, 0o644))
	must(os.Truncate(sparse, 1<<40))
	if _, err := Write(d, &bytes.Buffer{}, 1000); err == nil {
		t.Error("a sparse file was exported past the limit")
	}
}
