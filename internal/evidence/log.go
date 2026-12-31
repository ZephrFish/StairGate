// Package evidence is the append-only, hash-chained and signed audit log, and
// everything that reads it.
//
// # Files
//
// One directory per session: events.jsonl (one event per line) and seal.json
// (an ed25519 signature over the head of the chain). An event's hash is sha256
// over its JSON line with "hash" empty, so verification works on the exact
// bytes written. The seal is rewritten atomically every sealInterval events and
// on Close. Events after the last seal are chained but not authenticated.
//
// The log proves integrity to whoever holds the key. Someone who can read the
// signing key, or who restores an older copy of the whole directory, is not
// detected; keep the key and the logs apart, or export the head hash.
//
// # Evidence keys
//
// Producers use these keys in Event.Evidence. Summarise recognises them
// whatever the category, unless stated otherwise.
//
//	network     host, port, bytes_out, bytes_in, duration_ms, outcome, visibility.
//	            The observer has dest (one string) and ret (0 or negative errno)
//	            instead of host, port and outcome.
//	            visibility is "content" if the gateway inspected the traffic,
//	            anything else (such as "metadata_only") if it could not.
//	            conn pairs an opening event (network/connect_open,
//	            model/request_open) with its closing event; only the closing one
//	            is counted. count: how many refusals one event stands for;
//	            repeated: true if they were reported earlier than they are counted
//	dlp         findings: list of {category, location, action}
//	usage       the api.Usage JSON, either as the whole evidence or under the key
//	            "usage". Running totals: the latest per workload counts
//	process     pid, ppid, comm, path; ret and signal on exit
//	filesystem  path, op; ret when negative means the attempt failed; to for a
//	            rename. op is one of read, write, create, truncate, unlink, rename,
//	            or open with the Linux open flags in flags
//	workspace   changes: list of {path, kind}, or path and op;
//	            not_exported: count, sample (list of paths);
//	            applying, applied: digest of the patch
//	resource    cpu_seconds, memory_peak, pids, workspace_used
//	clock       skew_ms
//	observer    lost: number of kernel events lost since the previous report;
//	            observer: "attached", "missing" or "exited".
//	            In observer_file_events_capped, lost counts events over the cap
//	any         truncated: true if a path or value was cut
//	approval    op, target, id, by
//	lifecycle   unexpected: true if the workload ended in a way nobody asked for;
//	            reason
//
// Writer-owned events: lifecycle/recovered (torn_bytes, torn_sha256,
// sealed_seq, unsealed_events). Writer-owned replacement for oversized
// evidence: oversized, sha256, length.
package evidence

import (
	"bufio"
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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"stairgate/internal/api"
)

const (
	eventsName   = "events.jsonl"
	sealName     = "seal.json"
	maxLine      = 64 << 10 // one event on disk, newline excluded
	maxIdentity  = 256
	sealInterval = 64
	// chainRoom is what seq, prev and hash can add to a prepared event.
	chainRoom = 2*sha256.Size*2 + 20
	// hashTail ends every serialised event whose hash is still empty.
	hashTail = `"hash":""}`
)

// Log is the single writer of one session's evidence.
type Log struct {
	key ed25519.PrivateKey
	dir string

	scrubMu sync.RWMutex
	scrub   func([]byte) []byte

	mu      sync.Mutex
	f       *os.File
	session string
	seq     uint64
	head    string // hash of event seq
	sealed  uint64
	err     error // once set, nothing is ever accepted again
}

var errClosed = errors.New("evidence: log is closed")

// Open creates the evidence directory, or verifies and continues an existing
// one. It fails if another writer holds the log or if the log does not verify
// up to its seal. The only thing ever dropped is a torn final line, which was
// never acknowledged to a caller; its hash and length are recorded.
func Open(dir string, key ed25519.PrivateKey, scrub func([]byte) []byte) (*Log, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("evidence: invalid signing key")
	}
	if scrub == nil {
		return nil, errors.New("evidence: a scrub function is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, eventsName), os.O_RDWR|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{key: key, dir: dir, scrub: scrub, f: f}
	if err := l.recover(); err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("evidence: %s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("evidence: %s is writable by others", dir)
	}
	return nil
}

func (l *Log) recover() error {
	fi, err := l.f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("evidence: event log is not a regular file")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return errors.New("evidence: event log is accessible to others")
	}
	if err := syscall.Flock(int(l.f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("evidence: log is in use by another writer: %w", err)
	}
	s, err := readSeal(l.dir)
	if err != nil {
		return err
	}
	if fi.Size() == 0 && s == nil {
		return syncDir(l.dir)
	}
	st, err := scan(l.f, s, l.key.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	if st.v.Status == StatusTampered {
		return fmt.Errorf("evidence: refusing to continue a log that does not verify: %s", st.v.Problems[0])
	}
	l.session, l.seq, l.head, l.sealed = st.v.Session, st.v.Events, st.head, st.v.SealedSeq
	if l.seq == 0 && st.v.TornBytes == 0 {
		return nil // created but never used
	}
	if st.v.TornBytes > 0 {
		if err := l.f.Truncate(st.good); err != nil {
			return err
		}
		if err := l.f.Sync(); err != nil {
			return err
		}
	}
	// The seal must stop claiming completeness before anything follows it. It
	// keeps its old position: the unsealed tail is reported first.
	if s.Complete {
		if err := l.writeSeal(l.sealed, s.Hash, false); err != nil {
			return err
		}
	}
	ev := map[string]any{"sealed_seq": l.sealed, "unsealed_events": st.v.Unsealed, "torn_bytes": st.v.TornBytes}
	if st.v.TornBytes > 0 {
		ev["torn_sha256"] = st.v.TornSHA256
	}
	e := api.Event{
		Session: l.session, Workload: "unknown", Policy: "unknown", Agent: st.last.Agent,
		Source: api.SourceController, Category: "lifecycle", Action: "recovered", Decision: api.Observe, Evidence: ev,
	}
	if st.last.Workload != "" {
		e.Workload, e.Policy = st.last.Workload, st.last.Policy
	}
	if _, err := l.Append(e); err != nil {
		return err
	}
	return l.seal(false)
}

// SetScrub replaces the scrub function for events appended from now on. It may
// be called while other goroutines append. A nil function makes every later
// Append fail.
func (l *Log) SetScrub(f func([]byte) []byte) {
	l.scrubMu.Lock()
	l.scrub = f
	l.scrubMu.Unlock()
}

// Append validates, scrubs, chains and writes one event, and returns it as
// written once it is on stable storage. An error means the event is not
// recorded and the workload must stop. After an I/O error every later call
// fails too.
func (l *Log) Append(e api.Event) (api.Event, error) {
	out, err := l.append([]api.Event{e})
	if err != nil {
		return api.Event{}, err
	}
	return out[0], nil
}

// AppendBatch is Append for a burst of events with one write and one fsync. If
// any event is invalid none is written.
func (l *Log) AppendBatch(events []api.Event) error {
	if len(events) == 0 {
		return nil
	}
	_, err := l.append(events)
	return err
}

func (l *Log) append(events []api.Event) ([]api.Event, error) {
	l.scrubMu.RLock()
	scrub := l.scrub
	l.scrubMu.RUnlock()
	if scrub == nil {
		return nil, errors.New("evidence: a scrub function is required")
	}
	out := make([]api.Event, len(events))
	for i := range events {
		e, err := prepare(events[i], scrub)
		if err != nil {
			return nil, err
		}
		out[i] = e
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return nil, l.err
	}
	session := l.session
	if session == "" {
		session = out[0].Session
	}
	for i := range out {
		if out[i].Session != session {
			return nil, errors.New("evidence: event belongs to another session")
		}
	}
	seq, head := l.seq, l.head
	var buf bytes.Buffer
	for i := range out {
		e := &out[i]
		seq++
		e.Seq, e.Prev = seq, head
		line, err := json.Marshal(e)
		if err != nil {
			return nil, errors.New("evidence: event cannot be encoded")
		}
		head = hashLine(line)
		e.Hash = head
		buf.Write(line[:len(line)-2])
		buf.WriteString(head)
		buf.WriteString("\"}\n")
	}
	if l.session == "" {
		// Binds the log to its session before the first event, so that a
		// missing seal beside existing events is always a sign of tampering.
		l.session = session
		if err := l.writeSeal(0, "", false); err != nil {
			return nil, l.fail(err)
		}
	}
	if _, err := l.f.Write(buf.Bytes()); err != nil {
		return nil, l.fail(err)
	}
	if err := l.f.Sync(); err != nil {
		return nil, l.fail(err)
	}
	l.seq, l.head = seq, head
	if l.seq-l.sealed >= sealInterval {
		if err := l.seal(false); err != nil {
			return nil, l.fail(err)
		}
	}
	return out, nil
}

func (l *Log) fail(err error) error {
	l.err = fmt.Errorf("evidence: log failed and accepts nothing more: %w", err)
	return l.err
}

// Close seals the log as complete. After an earlier failure it only releases
// the file, leaving the log visibly incomplete.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.err
	if err == nil {
		err = l.seal(true)
	}
	if cerr := l.f.Close(); err == nil {
		err = cerr
	}
	l.f, l.err = nil, errClosed
	return err
}

func (l *Log) seal(complete bool) error { return l.writeSeal(l.seq, l.head, complete) }

// hashLine hashes a serialised event whose hash field is empty.
func hashLine(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

// prepare returns a validated, scrubbed copy of e that shares no memory with
// it and whose serialised form fits in maxLine.
func prepare(e api.Event, scrub func([]byte) []byte) (api.Event, error) {
	for _, f := range [...]struct{ name, value string }{
		{"session", e.Session}, {"workload", e.Workload}, {"category", e.Category},
		{"action", e.Action}, {"policy", e.Policy}, {"decision", string(e.Decision)}, {"source", string(e.Source)},
	} {
		if f.value == "" {
			return e, fmt.Errorf("evidence: event has no %s", f.name)
		}
	}
	for _, v := range [...]string{e.ID, e.Session, e.Workload, e.Agent, e.Category, e.Action, e.Policy} {
		if len(v) > maxIdentity || !utf8.ValidString(v) {
			return e, errors.New("evidence: identity field is too long or not UTF-8")
		}
	}
	switch e.Decision {
	case api.Allow, api.Deny, api.Redact, api.Observe, api.RequireApproval, api.Failed:
	default:
		return e, errors.New("evidence: unknown decision")
	}
	switch e.Source {
	case api.SourceController, api.SourceGateway, api.SourceObserver, api.SourceAgent:
	default:
		return e, errors.New("evidence: unknown source")
	}
	if e.Seq != 0 || e.Prev != "" || e.Hash != "" {
		return e, errors.New("evidence: seq, prev and hash belong to the writer")
	}
	if e.ID == "" {
		e.ID = api.NewID("evt_")
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.Round(0).UTC()

	s := scrubber{scrub: scrub, digests: e.Source != api.SourceAgent}
	var size int
	if len(e.Evidence) == 0 {
		e.Evidence = nil
	} else {
		// Through JSON first: producers put structs here, and only the plain
		// form has leaves that can be scrubbed.
		b, err := json.Marshal(e.Evidence)
		if err != nil {
			return e, errors.New("evidence: evidence cannot be encoded")
		}
		var plain map[string]any
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if err := d.Decode(&plain); err != nil {
			return e, errors.New("evidence: evidence cannot be encoded")
		}
		e.Evidence = s.object(plain)
		if b, err = json.Marshal(e.Evidence); err != nil {
			return e, errors.New("evidence: evidence cannot be encoded")
		}
		if size = len(b); size > maxLine/2 {
			sum := sha256.Sum256(b)
			e.Evidence = map[string]any{"oversized": true, "sha256": hex.EncodeToString(sum[:]), "length": size}
		}
	}
	if len(e.Context) == 0 {
		e.Context = nil
	} else {
		ctx := make(map[string]string, len(e.Context))
		for _, k := range sortedKeys(e.Context) {
			ctx[freeKey(ctx, s.text(k))] = s.leaf(k, e.Context[k])
		}
		e.Context = ctx
		b, err := json.Marshal(ctx)
		if err != nil {
			return e, errors.New("evidence: context cannot be encoded")
		}
		if len(b) > maxLine/4 {
			sum := sha256.Sum256(b)
			e.Context = map[string]string{"oversized": "true", "sha256": hex.EncodeToString(sum[:]), "length": strconv.Itoa(len(b))}
		}
	}
	b, err := json.Marshal(&e)
	if err != nil {
		return e, errors.New("evidence: event cannot be encoded") // e.g. a year JSON has no form for
	}
	if len(b)+chainRoom > maxLine {
		return e, errors.New("evidence: event is too large")
	}
	return e, nil
}

// scrubber applies the scrub function to every string of Evidence and Context,
// keys included. Working on decoded strings means a secret cannot hide behind
// JSON escaping and the result is always valid JSON. Numbers and identity
// fields are left alone.
type scrubber struct {
	scrub   func([]byte) []byte
	digests bool // keep digests, which an entropy detector would redact
}

var digestValue = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)

// isDigest needs both the name and the shape, so a secret that happens to be 64
// hex digits is still scrubbed under any other name.
func isDigest(key, v string) bool {
	switch {
	case key == "digest", key == "sha256", key == "policy", key == "hash",
		strings.HasSuffix(key, "_digest"), strings.HasSuffix(key, "_sha256"):
		return digestValue.MatchString(v)
	}
	return false
}

func (s scrubber) leaf(key, v string) string {
	if s.digests && isDigest(key, v) {
		return v
	}
	return s.text(v)
}

func (s scrubber) text(v string) string {
	if v == "" {
		return v
	}
	v = string(s.scrub([]byte(v)))
	if !utf8.ValidString(v) {
		v = strconv.Quote(v) // lossless, where JSON would substitute U+FFFD
	}
	return v
}

func (s scrubber) value(key string, v any) any {
	switch v := v.(type) {
	case string:
		return s.leaf(key, v)
	case []any:
		for i := range v {
			v[i] = s.value(key, v[i])
		}
	case map[string]any:
		return s.object(v)
	}
	return v
}

func (s scrubber) object(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for _, k := range sortedKeys(m) {
		out[freeKey(out, s.text(k))] = s.value(k, m[k])
	}
	return out
}

// freeKey keeps two keys apart that scrubbing made equal.
func freeKey[V any](m map[string]V, k string) string {
	for {
		if _, taken := m[k]; !taken {
			return k
		}
		k += "'"
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// lineReader yields newline-terminated lines of at most maxLine bytes.
type lineReader struct {
	r   *bufio.Reader
	off int64 // end of the last complete line
}

var errLongLine = errors.New("line is longer than any event")

// next returns the line without its newline. At the end of the file it returns
// io.EOF together with the unterminated remainder, if any. The slice is only
// valid until the next call.
func (l *lineReader) next() ([]byte, error) {
	b, err := l.r.ReadSlice('\n')
	switch {
	case err == nil:
		l.off += int64(len(b))
		return b[:len(b)-1], nil
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, errLongLine
	}
	return b, err
}

func newLineReader(r io.Reader) *lineReader {
	return &lineReader{r: bufio.NewReaderSize(r, maxLine+1)}
}
