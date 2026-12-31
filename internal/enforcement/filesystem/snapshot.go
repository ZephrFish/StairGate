package filesystem

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"stairgate/internal/api"
	"stairgate/internal/enforcement/filesystem/archive"
	"stairgate/internal/policy"
)

type Snapshot struct {
	Files  int
	Bytes  int64
	Digest string // "sha256:<hex>" of the tar

	Excluded []Exclusion // sorted by path; files that git ignores are not listed
}

type Exclusion struct{ Path, Category string }

// BuildSnapshot writes the part of repo that policy lets the agent see to w,
// as a deterministic tar. Each file is read once: the bytes that were hashed
// and scanned are the bytes that are archived.
//
// approved maps a path to the sha256 a person approved. That exact content is
// exempt from the built-in sensitive list and the content scan, as is any path
// in FSExceptions. Nothing lifts FSDeny.
func BuildSnapshot(ctx context.Context, repo string, eff *api.Effective, approved map[string]string, scan func(path string, data []byte) []api.Finding, w io.Writer) (*Snapshot, error) {
	paths, err := enumerate(ctx, repo)
	if err != nil {
		return nil, err
	}
	return build(ctx, repo, paths, eff, approved, scan, w)
}

// BuildTree is BuildSnapshot for a plain directory. Every file counts,
// whatever a .gitignore file in it says.
func BuildTree(ctx context.Context, dir string, eff *api.Effective, approved map[string]string, scan func(path string, data []byte) []api.Finding, w io.Writer) (*Snapshot, error) {
	paths, err := walk(ctx, dir)
	if err != nil {
		return nil, err
	}
	return build(ctx, dir, paths, eff, approved, scan, w)
}

func build(ctx context.Context, repo string, paths []string, eff *api.Effective, approved map[string]string, scan func(path string, data []byte) []api.Finding, w io.Writer) (*Snapshot, error) {
	root, err := os.OpenRoot(repo)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	defer root.Close()
	s := &Snapshot{}
	excluded := map[string]bool{}
	exclude := func(p, category string) {
		excluded[p] = true
		s.Excluded = append(s.Excluded, Exclusion{p, category})
	}
	sum := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(w, sum))
	links := map[string]string{}
	realDir := map[string]bool{".": true}

	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !filepath.IsLocal(p) || slices.ContainsFunc(strings.Split(p, "/"), archive.IsDotGit) {
			continue
		}
		// A tracked path below a directory that is now a symlink is not in the
		// work tree. Reading it would follow the link.
		if !isRealDir(root, path.Dir(p), realDir) {
			continue
		}
		fi, err := root.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue // tracked but deleted
		}
		if err != nil {
			return nil, fmt.Errorf("snapshot: %w", err)
		}
		if matchAny(eff.FSDeny, p) {
			exclude(p, catPolicy)
			continue
		}
		if fi.IsDir() {
			exclude(p, catSubmodule) // git lists a directory only for another repository
			continue
		}
		want, isApproved := approved[p]
		category, isSensitive := Classify(p)
		excepted := matchAny(eff.FSExceptions, p)
		isSensitive = isSensitive && !excepted
		if isSensitive && !isApproved {
			exclude(p, category)
			continue
		}

		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			if isSensitive {
				exclude(p, category) // an approval binds file content, which a link has none of
				continue
			}
			t, err := root.Readlink(p)
			if err != nil {
				return nil, fmt.Errorf("snapshot: %w", err)
			}
			links[p] = filepath.ToSlash(t)
			continue
		case !fi.Mode().IsRegular():
			exclude(p, catSpecial)
			continue
		}

		left := eff.Limits.WorkspaceBytes - s.Bytes
		data, mode, err := readFile(root, p, left)
		if err != nil {
			return nil, err
		}
		if isApproved {
			got := sha256.Sum256(data)
			isApproved = strings.EqualFold(strings.TrimPrefix(want, "sha256:"), hex.EncodeToString(got[:]))
		}
		if isSensitive && !isApproved {
			exclude(p, category)
			continue
		}
		if !isApproved && !excepted && scan != nil {
			findings := scan(p, data)
			if i := slices.IndexFunc(findings, func(f api.Finding) bool { return f.Action == "block" }); i >= 0 {
				exclude(p, catContent+findings[i].Category)
				continue
			}
		}
		if int64(len(data)) > left {
			return nil, fmt.Errorf("snapshot: the repository exceeds the workspace limit of %d bytes", eff.Limits.WorkspaceBytes)
		}
		if err := tw.WriteHeader(archive.Header(p, "", tar.TypeReg, int64(len(data)), mode)); err != nil {
			return nil, fmt.Errorf("snapshot: %w", err)
		}
		if _, err := tw.Write(data); err != nil {
			return nil, fmt.Errorf("snapshot: %w", err)
		}
		s.Files++
		s.Bytes += int64(len(data))
	}

	// Links come last, when every exclusion is known.
	visible := func(p string) bool {
		if p == "" {
			return true
		}
		for d := p; d != "."; d = path.Dir(d) {
			if excluded[d] {
				return false
			}
		}
		// Also refuse targets that git ignores, which were never enumerated.
		if matchAny(eff.FSDeny, p) {
			return false
		}
		_, hit := Classify(p)
		_, ok := approved[p]
		return !hit || ok || matchAny(eff.FSExceptions, p)
	}
	for _, p := range slices.Sorted(keys(links)) {
		if _, ok := archive.Resolve(links, p, visible); !ok {
			s.Excluded = append(s.Excluded, Exclusion{p, catSymlink})
			continue
		}
		if err := tw.WriteHeader(archive.Header(p, links[p], tar.TypeSymlink, 0, 0o777)); err != nil {
			return nil, fmt.Errorf("snapshot: %w", err)
		}
		s.Files++
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	slices.SortFunc(s.Excluded, func(a, b Exclusion) int { return cmp.Compare(a.Path, b.Path) })
	s.Digest = "sha256:" + hex.EncodeToString(sum.Sum(nil))
	return s, nil
}

func keys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func matchAny(patterns []string, p string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool { return policy.MatchPath(pat, p) })
}

func isRealDir(root *os.Root, d string, seen map[string]bool) bool {
	ok, known := seen[d]
	if !known {
		if ok = isRealDir(root, path.Dir(d), seen); ok {
			fi, err := root.Lstat(d)
			ok = err == nil && fi.IsDir()
		}
		seen[d] = ok
	}
	return ok
}

// readFile returns at most limit+1 bytes, so that the caller can tell a file
// that fits from one that does not.
func readFile(root *os.Root, p string, limit int64) ([]byte, fs.FileMode, error) {
	f, fi, err := archive.OpenRegular(root, p)
	if err != nil {
		return nil, 0, fmt.Errorf("snapshot: %w", err)
	}
	defer f.Close()
	var buf bytes.Buffer
	buf.Grow(int(min(fi.Size(), limit) + bytes.MinRead))
	if _, err := buf.ReadFrom(io.LimitReader(f, limit+1)); err != nil {
		return nil, 0, fmt.Errorf("snapshot: %w", err)
	}
	return buf.Bytes(), fi.Mode(), nil
}

// enumerate lists candidate files, sorted, relative to repo and with forward
// slashes. A directory in the result is a nested repository.
func enumerate(ctx context.Context, repo string) ([]string, error) {
	inGit, err := insideGit(repo)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	if !inGit {
		return walk(ctx, repo)
	}
	cmd := exec.CommandContext(ctx, "git",
		"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false",
		"-c", "core.quotePath=false", "-c", "protocol.allow=never",
		"ls-files", "-co", "--exclude-standard", "-z")
	cmd.Dir = repo
	// HOME stays so that the user's own ignore file still applies.
	cmd.Env = append(gitEnv(), "HOME="+os.Getenv("HOME"), "XDG_CONFIG_HOME="+os.Getenv("XDG_CONFIG_HOME"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("snapshot: git ls-files: %w: %.500s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	paths := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	for i, p := range paths {
		paths[i] = strings.TrimSuffix(p, "/")
	}
	slices.Sort(paths)
	paths = slices.Compact(paths) // an unmerged path is listed once per stage
	if len(paths) > 0 && paths[0] == "" {
		paths = paths[1:]
	}
	return paths, nil
}

func insideGit(dir string) (bool, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return false, err
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return false, err
	}
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		up := filepath.Dir(dir)
		if up == dir {
			return false, nil
		}
		dir = up
	}
}

func walk(ctx context.Context, repo string) ([]string, error) {
	repo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	var paths []string
	err = filepath.WalkDir(repo, func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			if archive.IsDotGit(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(repo, p)
		paths = append(paths, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	slices.Sort(paths)
	return paths, nil
}

// gitEnv isolates git from the caller's configuration and environment.
func gitEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_PAGER=cat",
	}
}

func Extract(r io.Reader, dest string, maxBytes int64) error {
	return archive.Extract(r, dest, maxBytes)
}
