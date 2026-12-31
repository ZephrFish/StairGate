package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"stairgate/internal/api"
)

// seal is the signed head of a chain.
type seal struct {
	Version   int       `json:"version"`
	Session   string    `json:"session"`
	Seq       uint64    `json:"seq"`
	Hash      string    `json:"hash"`
	Time      time.Time `json:"time"`
	Complete  bool      `json:"complete"`
	Signature []byte    `json:"signature,omitempty"`
}

const (
	sealVersion = 1
	maxSeal     = 16 << 10
)

// payload is what the signature covers. The prefix keeps a signature made here
// from being valid for anything else signed with the same key.
func (s seal) payload() []byte {
	s.Signature = nil
	b, err := json.Marshal(s)
	if err != nil {
		return nil // only a year out of range; nil never verifies, see scan
	}
	return append([]byte("stairgate evidence seal\n"), b...)
}

// writeSeal replaces the seal atomically. The caller holds l.mu or is alone.
func (l *Log) writeSeal(seq uint64, hash string, complete bool) error {
	s := seal{Version: sealVersion, Session: l.session, Seq: seq, Hash: hash, Time: time.Now().Round(0).UTC(), Complete: complete}
	s.Signature = ed25519.Sign(l.key, s.payload())
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := filepath.Join(l.dir, sealName+".tmp")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeNew(tmp, append(b, '\n')); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(l.dir, sealName)); err != nil {
		return err
	}
	if err := syncDir(l.dir); err != nil {
		return err
	}
	l.sealed = seq
	return nil
}

// writeNew creates path, which must not exist, with mode 0600 and syncs it.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// openRegular opens a regular file for reading without following a final
// symlink and without blocking on a FIFO.
func openRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("evidence: %s is not a regular file", path)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// readSeal returns nil if there is no seal, and a zero seal, which never
// verifies, if it is malformed.
func readSeal(dir string) (*seal, error) {
	f, _, err := openRegular(filepath.Join(dir, sealName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSeal+1))
	if err != nil {
		return nil, err
	}
	s := new(seal)
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if len(b) > maxSeal || d.Decode(s) != nil {
		return new(seal), nil
	}
	return s, nil
}

// Status is the overall result of a verification.
type Status string

const (
	// StatusValid: the chain is intact, the seal is genuine and says complete.
	StatusValid Status = "valid"
	// StatusIncomplete: intact up to a genuine seal at the last event, but the
	// log was never closed. It is in use, or its writer died and later events
	// may be missing.
	StatusIncomplete Status = "incomplete"
	// StatusUnsealed: as StatusIncomplete, but events or a torn line follow the
	// seal. That tail is chained but nothing authenticates it.
	StatusUnsealed Status = "unsealed_tail"
	// StatusTampered: the log is not what was written.
	StatusTampered Status = "tampered"
)

// Verification is the result of Verify. Only Valid means that the log can be
// relied on as a whole.
type Verification struct {
	Valid      bool      `json:"valid"`
	Status     Status    `json:"status"`
	Session    string    `json:"session"`
	Events     uint64    `json:"events"`
	SealedSeq  uint64    `json:"sealed_seq"`
	SealedAt   time.Time `json:"sealed_at"`
	Unsealed   uint64    `json:"unsealed_events"`
	TornBytes  int64     `json:"torn_bytes"`
	TornSHA256 string    `json:"torn_sha256,omitempty"`
	Problems   []string  `json:"problems,omitempty"`
	Warnings   []string  `json:"warnings,omitempty"`
}

const maxProblems = 20

func addCapped(list *[]string, format string, args ...any) {
	switch {
	case len(*list) < maxProblems:
		*list = append(*list, fmt.Sprintf(format, args...))
	case len(*list) == maxProblems:
		*list = append(*list, "further entries omitted")
	}
}

// Verify checks a log against its seal and the public key. Tampering is
// reported in the result; the error is for logs that cannot be read at all. It
// may run while the log is being written.
func Verify(dir string, pub ed25519.PublicKey) (*Verification, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("evidence: invalid public key")
	}
	// The seal first: events appended in between only lengthen the tail.
	s, err := readSeal(dir)
	if err != nil {
		return nil, err
	}
	f, _, err := openRegular(filepath.Join(dir, eventsName))
	if errors.Is(err, os.ErrNotExist) && s != nil {
		return &Verification{Status: StatusTampered, Problems: []string{"the event log is missing"}}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := scan(f, s, pub)
	if err != nil {
		return nil, err
	}
	return st.v, nil
}

type scanState struct {
	v    *Verification
	head string
	good int64 // offset just after the last complete line
	last api.Event
}

// maxClockStep is how far time may run backwards between events. Sources batch
// and race, so small steps are normal.
const maxClockStep = 5 * time.Second

// scan verifies the log in f, read from the start, in constant memory. A nil
// pub skips the signature, which only Prune may do.
func scan(f io.Reader, s *seal, pub ed25519.PublicKey) (*scanState, error) {
	v := &Verification{}
	st := &scanState{v: v}
	problem := func(format string, args ...any) { addCapped(&v.Problems, format, args...) }

	switch {
	case s == nil:
	case s.Version != sealVersion:
		problem("the seal is malformed")
	case pub != nil && !ed25519.Verify(pub, s.payload(), s.Signature):
		problem("the seal is not signed by this key")
	}
	if s != nil {
		v.Session, v.SealedSeq, v.SealedAt = s.Session, s.Seq, s.Time
	}

	r := newLineReader(f)
	var latest time.Time
	for line := 1; ; line++ {
		b, err := r.next()
		if err == io.EOF {
			if len(b) > 0 {
				sum := sha256.Sum256(b)
				v.TornBytes, v.TornSHA256 = int64(len(b)), hex.EncodeToString(sum[:])
			}
			break
		}
		if err == errLongLine {
			problem("line %d: longer than any event", line)
			break
		}
		if err != nil {
			return nil, err
		}
		var e api.Event
		if err := json.Unmarshal(b, &e); err != nil {
			problem("line %d: not an event", line)
			v.Events++
			continue
		}
		hash, ok := storedHash(b)
		if !ok || hash != e.Hash {
			problem("line %d: content does not match its hash", line)
		}
		if e.Seq != v.Events+1 {
			problem("line %d: sequence number %d where %d is due", line, e.Seq, v.Events+1)
		}
		if e.Prev != st.head {
			problem("line %d: does not follow the event before it", line)
		}
		if v.Session == "" {
			v.Session = e.Session
		}
		if e.Session != v.Session {
			problem("line %d: belongs to another session", line)
		}
		if s != nil && s.Seq != 0 && e.Seq == s.Seq && e.Hash != s.Hash {
			problem("line %d: differs from the sealed head", line)
		}
		if step := latest.Sub(e.Time); step > maxClockStep {
			addCapped(&v.Warnings, "line %d: the clock went back by %s", line, step.Round(time.Millisecond))
			latest = e.Time
		} else if e.Time.After(latest) {
			latest = e.Time
		}
		v.Events++
		st.head, st.last = e.Hash, e
	}
	st.good = r.off

	switch {
	case s == nil:
		if v.Events > 0 || v.TornBytes > 0 {
			problem("the seal is missing")
		}
	case v.Events < s.Seq:
		problem("truncated: the seal covers %d events, %d are present", s.Seq, v.Events)
	default:
		v.Unsealed = v.Events - s.Seq
		if s.Complete && (v.Unsealed > 0 || v.TornBytes > 0) {
			problem("data follows a seal that marks the log complete")
		}
	}
	switch {
	case len(v.Problems) > 0:
		v.Status = StatusTampered
	case v.Unsealed > 0 || v.TornBytes > 0:
		v.Status = StatusUnsealed
	case s == nil || !s.Complete:
		v.Status = StatusIncomplete
	default:
		v.Status, v.Valid = StatusValid, true
	}
	return st, nil
}

// storedHash recomputes the hash of a line as written. The hash is the last
// field, so blanking it is a splice rather than a re-encoding.
func storedHash(line []byte) (string, bool) {
	const tail = 2*sha256.Size + 2
	n := len(line) - tail
	if n <= 0 || !bytes.HasSuffix(line, []byte(`"}`)) || !bytes.HasSuffix(line[:n], []byte(hashTail[:len(hashTail)-2])) {
		return "", false
	}
	h := sha256.New()
	h.Write(line[:n])
	h.Write([]byte(`"}`))
	return hex.EncodeToString(h.Sum(nil)), true
}
