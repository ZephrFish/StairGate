// Package archive moves directory trees between trust zones as tar streams.
// Both ends assume that the other side, and the tree itself, is hostile. It has
// no dependencies so that the worker binary stays small.
package archive

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	maxEntries = 1 << 20
	maxPath    = 4096
	maxHops    = 40 // the kernel's own symlink limit
)

// Resolve follows p through links, a map from clean relative path to raw link
// target, and returns the path it ends at. It fails if any step leaves the
// root, is absolute or loops. A missing component counts as a directory, so
// the answer stays safe if that component is created later. visit, if set, is
// called for every link traversed and for the final path, and can refuse.
func Resolve(links map[string]string, p string, visit func(string) bool) (string, bool) {
	pending := strings.Split(p, "/")
	slices.Reverse(pending)
	cur := ""
	for hops := 0; len(pending) > 0; {
		c := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch c {
		case "", ".":
			continue
		case "..":
			if cur == "" {
				return "", false
			}
			cur = parent(cur)
			continue
		}
		next := c
		if cur != "" {
			next = cur + "/" + c
		}
		target, isLink := links[next]
		if !isLink {
			cur = next
			continue
		}
		if hops++; hops > maxHops || target == "" || target[0] == '/' || visit != nil && !visit(next) {
			return "", false
		}
		parts := strings.Split(target, "/")
		slices.Reverse(parts)
		pending = append(pending, parts...)
	}
	if visit != nil && !visit(cur) {
		return "", false
	}
	return cur, true
}

func parent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

// IsDotGit reports whether git, or a case-insensitive or Unicode-folding
// filesystem, could take the path component for ".git".
func IsDotGit(name string) bool {
	name = strings.Map(func(r rune) rune {
		switch {
		case r >= 0x200c && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x206a && r <= 0x206f, r == 0xfeff:
			return -1 // ignored by HFS+
		}
		return r
	}, name)
	name, _, _ = strings.Cut(name, ":")
	name = strings.ToLower(strings.TrimRight(name, " ."))
	return name == ".git" || name == "git~1"
}

// Extract unpacks a tar into dest, which must be empty or absent. It accepts
// regular files, directories and symlinks that stay inside dest, and fails on
// anything else. Every ".git" is dropped. Only the executable bit of a mode is
// kept. After an error dest holds no symlinks and must be discarded.
func Extract(r io.Reader, dest string, maxBytes int64) (err error) {
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()
	if names, err := readNames(root, 1); err != nil {
		return err
	} else if len(names) > 0 {
		return errors.New("extract: destination is not empty")
	}

	links := map[string]string{}
	var total int64
	tr := tar.NewReader(r)
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("extract: %w", err)
		}
		if n >= maxEntries {
			return errors.New("extract: too many entries")
		}
		name, err := cleanName(h.Name)
		if err != nil {
			return err
		}
		if name == "." && h.Typeflag == tar.TypeDir {
			continue
		}
		if slices.ContainsFunc(strings.Split(name, "/"), IsDotGit) {
			continue
		}
		// Links are created last, so nothing here can be written through one.
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return fmt.Errorf("extract: %w", err)
			}
		case tar.TypeReg:
			if h.Size > maxBytes-total {
				return fmt.Errorf("extract: content exceeds %d bytes", maxBytes)
			}
			total += h.Size
			mode := os.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			if err := writeFile(root, name, mode, tr); err != nil {
				return fmt.Errorf("extract: %w", err)
			}
		case tar.TypeSymlink:
			if _, dup := links[name]; dup {
				return fmt.Errorf("extract: duplicate entry %q", name)
			}
			links[name] = h.Linkname
		default:
			return fmt.Errorf("extract: %q has forbidden type %q", name, h.Typeflag)
		}
	}

	made := make([]string, 0, len(links))
	defer func() {
		if err != nil {
			for _, l := range made {
				root.Remove(l)
			}
		}
	}()
	names := sortedKeys(links)
	for _, l := range names {
		if _, ok := Resolve(links, l, nil); !ok {
			return fmt.Errorf("extract: symlink %q does not resolve within the workspace", l)
		}
	}
	for _, l := range names {
		if d := path.Dir(l); d != "." {
			if err := root.MkdirAll(d, 0o755); err != nil {
				return fmt.Errorf("extract: %w", err)
			}
		}
		if err := root.Symlink(links[l], l); err != nil {
			return fmt.Errorf("extract: %w", err)
		}
		made = append(made, l)
	}
	// Ask the filesystem as well: it may fold case or Unicode forms that
	// Resolve treats as distinct.
	for _, l := range names {
		if _, err := root.Stat(l); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("extract: symlink %q does not resolve within the workspace", l)
		}
	}
	return nil
}

func cleanName(name string) (string, error) {
	bad := name == "" || len(name) > maxPath || name[0] == '/' || strings.IndexByte(name, 0) >= 0 ||
		slices.Contains(strings.Split(name, "/"), "..") || !filepath.IsLocal(filepath.FromSlash(name))
	if bad {
		return "", fmt.Errorf("extract: unsafe path %.100q", name)
	}
	return path.Clean(name), nil
}

func writeFile(root *os.Root, name string, mode os.FileMode, r io.Reader) error {
	if d := path.Dir(name); d != "." {
		if err := root.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	return errors.Join(err, f.Close())
}

// Write archives the regular files, directories and safe symlinks below dir,
// without the ".git" at its root. It returns the paths it left out: special
// files, and symlinks that do not resolve within dir. maxBytes bounds the
// apparent size, which sparse files and hard links can inflate.
func Write(dir string, w io.Writer, maxBytes int64) (skipped []string, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	a := &writer{tw: tar.NewWriter(w), left: maxBytes, links: map[string]string{}}
	if err := a.dir(root, ""); err != nil {
		return a.skipped, fmt.Errorf("export: %w", err)
	}
	for _, l := range sortedKeys(a.links) {
		if _, ok := Resolve(a.links, l, nil); !ok {
			a.skipped = append(a.skipped, l)
			continue
		}
		if err := a.tw.WriteHeader(Header(l, a.links[l], tar.TypeSymlink, 0, 0o777)); err != nil {
			return a.skipped, fmt.Errorf("export: %w", err)
		}
	}
	return a.skipped, a.tw.Close()
}

type writer struct {
	tw      *tar.Writer
	left    int64
	entries int
	links   map[string]string
	skipped []string
}

func (a *writer) dir(d *os.Root, prefix string) error {
	names, err := readNames(d, maxEntries-a.entries+1)
	if errors.Is(err, fs.ErrPermission) {
		d.Chmod(".", 0o700)
		names, err = readNames(d, maxEntries-a.entries+1)
	}
	if err != nil {
		return err
	}
	if a.entries += len(names); a.entries > maxEntries {
		return errors.New("too many entries")
	}
	slices.Sort(names)
	for _, name := range names {
		if prefix == "" && IsDotGit(name) {
			continue
		}
		p := prefix + name
		if len(p) > maxPath {
			return errors.New("path too long")
		}
		fi, err := d.Lstat(name)
		if err != nil {
			return err
		}
		switch {
		case fi.IsDir():
			if err := a.tw.WriteHeader(Header(p+"/", "", tar.TypeDir, 0, 0o755)); err != nil {
				return err
			}
			if fi.Mode().Perm()&0o700 != 0o700 {
				d.Chmod(name, 0o700) // the owner can always undo its own chmod
			}
			sub, err := d.OpenRoot(name)
			if err != nil {
				return err
			}
			err = a.dir(sub, p+"/")
			sub.Close()
			if err != nil {
				return err
			}
		case fi.Mode().IsRegular():
			if err := a.file(d, name, p, fi); err != nil {
				return err
			}
		case fi.Mode()&fs.ModeSymlink != 0:
			t, err := d.Readlink(name)
			if err != nil {
				return err
			}
			a.links[p] = t
		default:
			a.skipped = append(a.skipped, p)
		}
	}
	return nil
}

func (a *writer) file(d *os.Root, name, p string, was fs.FileInfo) error {
	if was.Mode().Perm()&0o400 == 0 {
		d.Chmod(name, was.Mode().Perm()|0o400)
	}
	f, fi, err := OpenRegular(d, name)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi.Size() > a.left {
		return errors.New("content exceeds the workspace limit; a sparse file or many hard links can cause this")
	}
	a.left -= fi.Size()
	if err := a.tw.WriteHeader(Header(p, "", tar.TypeReg, fi.Size(), was.Mode())); err != nil {
		return err
	}
	if _, err := io.CopyN(a.tw, f, fi.Size()); err != nil {
		return fmt.Errorf("%q changed while it was read", p)
	}
	return nil
}

// OpenRegular opens name for reading if it is a regular file. It cannot block
// on a FIFO, and what it returns is the file that was checked.
func OpenRegular(d *os.Root, name string) (*os.File, fs.FileInfo, error) {
	before, err := d.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%q is not a regular file", name)
	}
	f, err := d.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || !os.SameFile(before, fi)) {
		err = fmt.Errorf("%q changed while it was opened", name)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// Header builds a header that depends on nothing but its arguments.
func Header(name, link string, typ byte, size int64, mode fs.FileMode) *tar.Header {
	perm := int64(0o644)
	if typ != tar.TypeReg || mode&0o111 != 0 {
		perm = 0o755
	}
	return &tar.Header{Name: name, Linkname: link, Typeflag: typ, Size: size, Mode: perm, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
}

func readNames(d *os.Root, limit int) ([]string, error) {
	f, err := d.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(limit)
	if err == io.EOF {
		err = nil
	}
	return names, err
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
