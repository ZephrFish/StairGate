package evidence

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"stairgate/internal/api"
)

// Filter selects events. Zero fields match everything.
type Filter struct {
	Category string
	Decision api.Decision
	Agent    string
	Source   api.Source
	Since    time.Time
	Limit    int // keep only the most recent Limit matches
}

func (f *Filter) match(e *api.Event) bool {
	return (f.Category == "" || f.Category == e.Category) &&
		(f.Decision == "" || f.Decision == e.Decision) &&
		(f.Agent == "" || f.Agent == e.Agent) &&
		(f.Source == "" || f.Source == e.Source) &&
		!e.Time.Before(f.Since)
}

// Scan calls fn for each matching event in order, in constant memory. Limit is
// ignored. It does not verify anything: use Verify for that. A torn final line
// is skipped; any other malformed line is an error.
func Scan(dir string, f Filter, fn func(api.Event) error) error {
	file, _, err := openRegular(filepath.Join(dir, eventsName))
	if err != nil {
		return err
	}
	defer file.Close()
	r := newLineReader(file)
	for line := 1; ; line++ {
		b, err := r.next()
		if err == io.EOF {
			return nil
		}
		var e api.Event
		if err == nil && json.Unmarshal(b, &e) != nil {
			err = errors.New("not an event")
		}
		if err != nil {
			return fmt.Errorf("evidence: line %d: %w", line, err)
		}
		if f.match(&e) {
			if err := fn(e); err != nil {
				return err
			}
		}
	}
}

// Read returns the matching events, oldest first. Memory is bounded by Limit
// if one is set; use Scan for whole logs of unknown size.
func Read(dir string, f Filter) ([]api.Event, error) {
	if f.Limit < 0 {
		return nil, errors.New("evidence: negative limit")
	}
	var out []api.Event
	next := 0 // oldest entry once out is a full ring
	err := Scan(dir, f, func(e api.Event) error {
		if f.Limit > 0 && len(out) == f.Limit {
			out[next] = e
			next = (next + 1) % f.Limit
		} else {
			out = append(out, e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if next == 0 {
		return out, nil
	}
	return append(append(make([]api.Event, 0, len(out)), out[next:]...), out[:next]...), nil
}

// Prune deletes the session directories directly under root whose log was
// closed more than olderThan before now, and returns their paths. A directory
// is deleted only if it holds an intact log whose seal says complete and that
// nobody has open. Anything else, including symlinks, damaged logs and
// directories of another kind, is left alone.
func Prune(root string, olderThan time.Duration, now time.Time) ([]string, error) {
	if olderThan < 0 {
		return nil, errors.New("evidence: negative retention")
	}
	fi, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("evidence: %s is not a directory", root)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	entries, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return nil, err
	}
	var removed []string
	var errs []error
	for _, d := range entries {
		if !d.IsDir() { // false for symlinks
			continue
		}
		path := filepath.Join(root, d.Name())
		f := expired(path, now.Add(-olderThan))
		if f == nil {
			continue
		}
		// Relative to the opened root and without following links.
		if err := r.RemoveAll(d.Name()); err != nil {
			errs = append(errs, err)
		} else {
			removed = append(removed, path)
		}
		f.Close()
	}
	return removed, errors.Join(errs...)
}

// expired returns the locked event log if dir is a complete session sealed
// before cutoff, else nil. The lock keeps a writer from reopening the log while
// it is deleted.
func expired(dir string, cutoff time.Time) *os.File {
	s, err := readSeal(dir)
	if err != nil || s == nil || !s.Complete || !s.Time.Before(cutoff) {
		return nil
	}
	f, _, err := openRegular(filepath.Join(dir, eventsName))
	if err != nil {
		return nil
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
		// Again under the lock: the log may have been continued since.
		if s, err = readSeal(dir); err == nil && s != nil && s.Time.Before(cutoff) {
			if st, err := scan(f, s, nil); err == nil && st.v.Valid {
				return f
			}
		}
	}
	f.Close()
	return nil
}
