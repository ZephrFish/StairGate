package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"stairgate/internal/api"
)

// Assembled so that secret scanners do not flag this file.
var secret = "AKIA" + strings.Repeat("Q7", 8)

func scrubSecret(b []byte) []byte { return bytes.ReplaceAll(b, []byte(secret), []byte("[redacted]")) }

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func event(session string, n int) api.Event {
	return api.Event{
		Session: session, Workload: "wl", Agent: "main", Source: api.SourceGateway, Category: "network",
		Action: "connect", Policy: "sha256:" + strings.Repeat("a", 64), Decision: api.Allow, Evidence: map[string]any{"n": n},
	}
}

func open(t *testing.T, dir string, k ed25519.PrivateKey) *Log {
	t.Helper()
	l, err := Open(dir, k, scrubSecret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func write(t *testing.T, l *Log, session string, n int) {
	t.Helper()
	for i := range n {
		if _, err := l.Append(event(session, i)); err != nil {
			t.Fatal(err)
		}
	}
}

// crash abandons a log without sealing it, as a killed process would.
func crash(l *Log) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.f.Close()
	l.f, l.err = nil, errClosed
}

func verify(t *testing.T, dir string, k ed25519.PrivateKey) *Verification {
	t.Helper()
	v, err := Verify(dir, pub(k))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func lines(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, eventsName))
	if err != nil {
		t.Fatal(err)
	}
	return strings.SplitAfter(strings.TrimSuffix(string(b), "\n")+"\n", "\n")[:bytes.Count(b, []byte("\n"))]
}

func put(t *testing.T, dir string, ls []string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, eventsName), []byte(strings.Join(ls, "")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAppendAndVerify(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	l := open(t, dir, k)
	local := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	e := event("s1", 1)
	e.Time = local
	got, err := l.Append(e)
	if err != nil {
		t.Fatal(err)
	}
	if got.Seq != 1 || got.Prev != "" || len(got.Hash) != 64 || got.ID == "" || got.Time.Location() != time.UTC || !got.Time.Equal(local) {
		t.Errorf("unexpected event %+v", got)
	}
	// The hash as anyone else would compute it.
	h := got
	h.Hash = ""
	if want := strings.TrimPrefix(api.Digest(h), "sha256:"); got.Hash != want {
		t.Errorf("hash %s, canonical JSON gives %s", got.Hash, want)
	}
	if v := verify(t, dir, k); v.Valid || v.Status != StatusUnsealed {
		t.Errorf("open log: %+v", v)
	}
	write(t, l, "s1", sealInterval)
	if v := verify(t, dir, k); v.SealedSeq < sealInterval {
		t.Errorf("not sealed at the interval: %+v", v)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if v := verify(t, dir, k); !v.Valid || v.Events != sealInterval+1 || v.Session != "s1" {
		t.Errorf("closed log: %+v", v)
	}
	if _, err := l.Append(event("s1", 0)); err == nil {
		t.Error("closed log accepted an event")
	}
	for _, name := range []string{eventsName, sealName} {
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
}

func TestAppendValidation(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	l := open(t, dir, k)
	write(t, l, "s1", 1)
	for name, f := range map[string]func(e *api.Event){
		"session":          func(e *api.Event) { e.Session = "" },
		"workload":         func(e *api.Event) { e.Workload = "" },
		"category":         func(e *api.Event) { e.Category = "" },
		"action":           func(e *api.Event) { e.Action = "" },
		"policy":           func(e *api.Event) { e.Policy = "" },
		"decision":         func(e *api.Event) { e.Decision = "" },
		"source":           func(e *api.Event) { e.Source = "" },
		"unknown decision": func(e *api.Event) { e.Decision = "maybe" },
		"unknown source":   func(e *api.Event) { e.Source = "elsewhere" },
		"other session":    func(e *api.Event) { e.Session = "s2" },
		"forged seq":       func(e *api.Event) { e.Seq = 9 },
		"forged hash":      func(e *api.Event) { e.Hash = "00" },
		"huge identity":    func(e *api.Event) { e.Agent = strings.Repeat("a", maxIdentity+1) },
		"invalid UTF-8":    func(e *api.Event) { e.Agent = "\xff" },
		"unencodable":      func(e *api.Event) { e.Evidence["f"] = func() {} },
		"year 10000":       func(e *api.Event) { e.Time = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		e := event("s1", 1)
		f(&e)
		if _, err := l.Append(e); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if err := l.AppendBatch([]api.Event{event("s1", 1), e}); err == nil {
			t.Errorf("%s: accepted in a batch", name)
		}
	}
	if n := len(lines(t, dir)); n != 1 {
		t.Errorf("%d lines after rejected events, want 1", n)
	}
	write(t, l, "s1", 1) // invalid input must not disable the log
}

func TestAppendBatch(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	l := open(t, dir, k)
	batch := make([]api.Event, 3*sealInterval)
	for i := range batch {
		batch[i] = event("s1", i)
	}
	if err := errors.Join(l.AppendBatch(nil), l.AppendBatch(batch), l.AppendBatch(batch[:1]), l.Close()); err != nil {
		t.Fatal(err)
	}
	if batch[0].Hash != "" {
		t.Error("the caller's events were modified")
	}
	if v := verify(t, dir, k); !v.Valid || v.Events != 3*sealInterval+1 {
		t.Errorf("%+v", v)
	}
}

func TestConcurrentAppend(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	l := open(t, dir, k)
	const workers, each = 8, 20
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				l.SetScrub(scrubSecret)
				var err error
				if w%2 == 0 {
					_, err = l.Append(event("s1", i))
				} else {
					err = l.AppendBatch([]api.Event{event("s1", i), event("s1", i)})
				}
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if v := verify(t, dir, k); !v.Valid || v.Events != workers/2*each*3 {
		t.Errorf("%+v", v)
	}
}

func TestSingleWriter(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	open(t, dir, k)
	if _, err := Open(dir, k, scrubSecret); err == nil {
		t.Error("second writer admitted")
	}
}

func TestStickyError(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	l := open(t, dir, k)
	write(t, l, "s1", 2)
	good := l.f
	ro, err := os.Open(filepath.Join(dir, eventsName))
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	l.f = ro // writes fail
	if _, err := l.Append(event("s1", 0)); err == nil {
		t.Fatal("write error not reported")
	}
	l.f = good // the cause goes away, the refusal must not
	if _, err := l.Append(event("s1", 0)); err == nil {
		t.Error("log accepted an event after a failure")
	}
	if err := l.AppendBatch([]api.Event{event("s1", 0)}); err == nil {
		t.Error("log accepted a batch after a failure")
	}
	if err := l.Close(); err == nil {
		t.Error("Close hid the failure")
	}
	if v := verify(t, dir, k); v.Valid {
		t.Error("a failed log verifies as complete")
	}
}

func TestScrub(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	// Also redacts any run of 64 hex digits, like an entropy detector.
	hexRun := strings.Repeat("0123456789abcdef", 4)
	l, err := Open(dir, k, func(b []byte) []byte {
		return bytes.ReplaceAll(scrubSecret(b), []byte(hexRun), []byte("[hex]"))
	})
	if err != nil {
		t.Fatal(err)
	}
	e := event("s1", 1)
	e.Policy = "sha256:" + hexRun
	e.Evidence = map[string]any{
		"path":              "/x/" + secret,
		"nested":            []any{map[string]any{"a\n\"" + secret: "b\\" + secret + "\x00"}},
		"typed":             []api.Finding{{Category: "aws_access_key", Location: secret, Action: "block"}},
		"digest":            "sha256:" + hexRun,
		"note":              hexRun,
		"big":               int64(1<<62 + 1),
		secret:              1,
		"[redacted]":        2,
		"patch_sha256":      hexRun,
		"other_sha256":      secret,
		"binary":            json.RawMessage(`"\u0041` + secret[1:] + `"`),
		"unrelated boolean": true,
	}
	e.Context = map[string]string{"cmd": "x " + secret, secret: "v"}
	got, err := l.Append(e)
	if err != nil {
		t.Fatal(err)
	}
	if e.Evidence["path"] != "/x/"+secret {
		t.Error("the caller's event was modified")
	}
	a := e
	a.Source, a.Evidence, a.Context = api.SourceAgent, map[string]any{"digest": hexRun}, nil
	if _, err := l.Append(a); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	ls := lines(t, dir)
	if strings.Contains(strings.Join(ls, ""), secret) {
		t.Error("the secret reached the log")
	}
	if got.Policy != e.Policy || got.Evidence["digest"] != "sha256:"+hexRun || got.Evidence["patch_sha256"] != hexRun {
		t.Error("a digest was damaged")
	}
	if got.Evidence["note"] != "[hex]" {
		t.Error("the digest exemption applies to other keys")
	}
	if strings.Contains(ls[1], `"digest":"`+hexRun) {
		t.Error("the digest exemption applies to agent events")
	}
	if !strings.Contains(ls[0], `"big":4611686018427387905`) {
		t.Error("a large integer lost precision")
	}
	if got.Evidence["[redacted]"] == nil || got.Evidence["[redacted]'"] == nil {
		t.Error("keys merged by scrubbing")
	}
	if v := verify(t, dir, k); !v.Valid {
		t.Errorf("%+v", v)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "n"), k, nil); err == nil {
		t.Error("a log without a scrub function was opened")
	}
}

func TestOversizedEvent(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	l := open(t, dir, k)
	e := event("s1", 1)
	e.Evidence = map[string]any{"x": strings.Repeat("<", 100_000)}
	e.Context = map[string]string{"y": strings.Repeat("\x01", 20_000)}
	got, err := l.Append(e)
	if err != nil {
		t.Fatal(err)
	}
	if got.Evidence["oversized"] != true || got.Evidence["length"] != 600_008 || len(got.Evidence["sha256"].(string)) != 64 || got.Context["oversized"] != "true" {
		t.Errorf("evidence %v context %v", got.Evidence, got.Context)
	}
	if n := len(lines(t, dir)[0]); n > maxLine {
		t.Errorf("line of %d bytes", n)
	}
}

func TestTamperMatrix(t *testing.T) {
	k, other := newKey(t), newKey(t)
	build := func(t *testing.T, session string, key ed25519.PrivateKey) string {
		dir := filepath.Join(t.TempDir(), session)
		l := open(t, dir, key)
		write(t, l, session, 10)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	// rehash fixes hashes and links after an edit, as an attacker without the
	// key would.
	rehash := func(ls []string) []string {
		prev := ""
		out := make([]string, len(ls))
		for i, l := range ls {
			var e api.Event
			if err := json.Unmarshal([]byte(l), &e); err != nil {
				t.Fatal(err)
			}
			e.Seq, e.Prev, e.Hash = uint64(i+1), prev, ""
			e.Hash = strings.TrimPrefix(api.Digest(e), "sha256:")
			prev = e.Hash
			b, _ := json.Marshal(e)
			out[i] = string(b) + "\n"
		}
		return out
	}
	editSeal := func(t *testing.T, dir string, f func(s map[string]any)) {
		p := filepath.Join(dir, sealName)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var s map[string]any
		json.Unmarshal(b, &s)
		f(s)
		b, _ = json.Marshal(s)
		os.WriteFile(p, b, 0o600)
	}
	for _, tc := range []struct {
		name   string
		tamper func(t *testing.T, dir string)
	}{
		{"edit", func(t *testing.T, d string) {
			ls := lines(t, d)
			ls[4] = strings.Replace(ls[4], `"allow"`, `"deny"`, 1)
			put(t, d, ls)
		}},
		{"edit whitespace", func(t *testing.T, d string) {
			ls := lines(t, d)
			ls[4] = strings.Replace(ls[4], `{"time":`, `{ "time":`, 1)
			put(t, d, ls)
		}},
		{"edit and rehash", func(t *testing.T, d string) {
			ls := lines(t, d)
			ls[4] = strings.Replace(ls[4], `"allow"`, `"deny"`, 1)
			put(t, d, rehash(ls))
		}},
		{"delete", func(t *testing.T, d string) { ls := lines(t, d); put(t, d, append(ls[:4:4], ls[5:]...)) }},
		{"delete and rehash", func(t *testing.T, d string) { ls := lines(t, d); put(t, d, rehash(append(ls[:4:4], ls[5:]...))) }},
		{"delete first", func(t *testing.T, d string) { put(t, d, lines(t, d)[1:]) }},
		{"insert", func(t *testing.T, d string) {
			ls := lines(t, d)
			put(t, d, append(ls[:4:4], append([]string{ls[3]}, ls[4:]...)...))
		}},
		{"insert and rehash", func(t *testing.T, d string) {
			ls := lines(t, d)
			put(t, d, rehash(append(ls[:4:4], append([]string{ls[3]}, ls[4:]...)...)))
		}},
		{"insert blank line", func(t *testing.T, d string) { ls := lines(t, d); ls[3] += "\n"; put(t, d, ls) }},
		{"reorder", func(t *testing.T, d string) { ls := lines(t, d); ls[3], ls[4] = ls[4], ls[3]; put(t, d, ls) }},
		{"truncate", func(t *testing.T, d string) { put(t, d, lines(t, d)[:7]) }},
		{"truncate inside a line", func(t *testing.T, d string) { ls := lines(t, d); ls[9] = ls[9][:20]; put(t, d, ls) }},
		{"empty", func(t *testing.T, d string) { put(t, d, nil) }},
		{"remove log", func(t *testing.T, d string) { os.Remove(filepath.Join(d, eventsName)) }},
		{"append", func(t *testing.T, d string) { ls := lines(t, d); put(t, d, rehash(append(ls, ls[0]))) }},
		{"append garbage", func(t *testing.T, d string) { put(t, d, append(lines(t, d), "x")) }},
		{"endless line", func(t *testing.T, d string) { put(t, d, append(lines(t, d), strings.Repeat("x", 2*maxLine))) }},
		{"remove seal", func(t *testing.T, d string) { os.Remove(filepath.Join(d, sealName)) }},
		{"garbage seal", func(t *testing.T, d string) { os.WriteFile(filepath.Join(d, sealName), []byte("{"), 0o600) }},
		{"seal of another session", func(t *testing.T, d string) {
			b, _ := os.ReadFile(filepath.Join(build(t, "s2", k), sealName))
			os.WriteFile(filepath.Join(d, sealName), b, 0o600)
		}},
		{"seal by another key", func(t *testing.T, d string) {
			b, _ := os.ReadFile(filepath.Join(build(t, "s1", other), sealName))
			os.WriteFile(filepath.Join(d, sealName), b, 0o600)
		}},
		{"seal edited and log truncated", func(t *testing.T, d string) {
			ls := lines(t, d)[:7]
			var e api.Event
			json.Unmarshal([]byte(ls[6]), &e)
			put(t, d, ls)
			editSeal(t, d, func(s map[string]any) { s["seq"], s["hash"] = 7, e.Hash })
		}},
		{"seal unmarked as complete", func(t *testing.T, d string) { editSeal(t, d, func(s map[string]any) { s["complete"] = false }) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := build(t, "s1", k)
			if v := verify(t, dir, k); !v.Valid {
				t.Fatalf("before tampering: %+v", v)
			}
			tc.tamper(t, dir)
			if v := verify(t, dir, k); v.Valid || v.Status != StatusTampered || len(v.Problems) == 0 {
				t.Errorf("not detected: %+v", v)
			}
			if l, err := Open(dir, k, scrubSecret); err == nil {
				l.Close()
				t.Error("a tampered log was continued")
			}
		})
	}
	if v := verify(t, build(t, "s1", k), other); v.Status != StatusTampered {
		t.Errorf("wrong key: %+v", v)
	}
	if _, err := Verify(build(t, "s1", k), nil); err == nil {
		t.Error("nil key accepted")
	}
}

func TestClockWarning(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	l := open(t, dir, k)
	at := time.Now()
	for _, d := range []time.Duration{0, -4 * time.Second, time.Second, -5 * time.Second, -5 * time.Second, 0} {
		e := event("s1", 0)
		e.Time = at.Add(d)
		if _, err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	if v := verify(t, dir, k); !v.Valid || len(v.Warnings) != 1 {
		t.Errorf("%+v", v)
	}
}

func TestCrashRecovery(t *testing.T) {
	k := newKey(t)
	const torn = `{"time":"2026-01-01T00:00:00Z","id":"evt_`
	for _, tc := range []struct {
		name     string
		events   int
		torn     string
		unsealed uint64
	}{
		{"between events", 5, "", 5},
		{"inside a write", 5, torn, 5},
		{"after a seal", sealInterval, "", 0},
		{"torn after a seal", sealInterval, torn, 0},
		{"complete line without newline", 3, `{}`, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "s")
			l := open(t, dir, k)
			write(t, l, "s1", tc.events)
			crash(l)
			f, _ := os.OpenFile(filepath.Join(dir, eventsName), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString(tc.torn)
			f.Close()

			v := verify(t, dir, k)
			want := StatusUnsealed
			if tc.unsealed == 0 && tc.torn == "" {
				want = StatusIncomplete
			}
			if v.Valid || v.Status != want || v.Unsealed != tc.unsealed || v.TornBytes != int64(len(tc.torn)) {
				t.Errorf("after the crash: %+v", v)
			}
			evs, err := Read(dir, Filter{})
			if err != nil || len(evs) != tc.events {
				t.Errorf("read %d events, %v", len(evs), err)
			}

			l = open(t, dir, k)
			write(t, l, "s1", 1)
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			if v := verify(t, dir, k); !v.Valid || v.Events != uint64(tc.events+2) {
				t.Errorf("after recovery: %+v", v)
			}
			evs, err = Read(dir, Filter{Category: "lifecycle"})
			if err != nil || len(evs) != 1 {
				t.Fatalf("%v %v", evs, err)
			}
			r := evs[0]
			if r.Action != "recovered" || r.Workload != "wl" || r.Evidence["torn_bytes"] != float64(len(tc.torn)) || r.Evidence["unsealed_events"] != float64(tc.unsealed) {
				t.Errorf("recovered event %+v", r)
			}
			if tc.torn != "" && r.Evidence["torn_sha256"] != v.TornSHA256 {
				t.Error("hash of the torn line not kept")
			}
		})
	}

	t.Run("first write torn", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "s")
		l := open(t, dir, k)
		l.session = "s1"
		if err := l.writeSeal(0, "", false); err != nil {
			t.Fatal(err)
		}
		crash(l)
		put(t, dir, []string{torn})
		l = open(t, dir, k)
		write(t, l, "s1", 1)
		l.Close()
		if v := verify(t, dir, k); !v.Valid || v.Events != 2 {
			t.Errorf("%+v", v)
		}
	})

	t.Run("reopen a complete log", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "s")
		l := open(t, dir, k)
		write(t, l, "s1", 3)
		l.Close()
		l = open(t, dir, k)
		if v := verify(t, dir, k); v.Status != StatusIncomplete || v.Events != 4 {
			t.Errorf("while reopened: %+v", v)
		}
		crash(l)
		if v := verify(t, dir, k); v.Status != StatusIncomplete {
			t.Errorf("after a second crash: %+v", v)
		}
	})

	t.Run("never used", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "s")
		crash(open(t, dir, k))
		open(t, dir, k).Close()
		l := open(t, dir, k)
		write(t, l, "s1", 1)
		l.Close()
		if v := verify(t, dir, k); !v.Valid || v.Events != 1 {
			t.Errorf("%+v", v)
		}
	})
}

func TestOpenRefusesUnsafeFiles(t *testing.T) {
	k := newKey(t)
	for name, prepare := range map[string]func(dir string){
		"symlinked log": func(d string) { os.Symlink(filepath.Join(d, "..", "target"), filepath.Join(d, eventsName)) },
		"readable log": func(d string) {
			os.WriteFile(filepath.Join(d, eventsName), nil, 0o644)
			os.Chmod(filepath.Join(d, eventsName), 0o644)
		},
		"directory":      func(d string) { os.Mkdir(filepath.Join(d, eventsName), 0o700) },
		"shared folder":  func(d string) { os.Chmod(d, 0o777) },
		"symlinked seal": func(d string) { os.Symlink("/dev/null", filepath.Join(d, sealName)) },
	} {
		dir := filepath.Join(t.TempDir(), "s")
		os.Mkdir(dir, 0o700)
		prepare(dir)
		if l, err := Open(dir, k, scrubSecret); err == nil {
			l.Close()
			t.Errorf("%s: opened", name)
		}
	}
	if _, err := os.Stat(filepath.Join(t.TempDir(), "target")); err == nil {
		t.Error("symlink followed")
	}
}

func TestReadFilter(t *testing.T) {
	dir, k := filepath.Join(t.TempDir(), "s"), newKey(t)
	l := open(t, dir, k)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var batch []api.Event
	for i := range 20 {
		e := event("s1", i)
		e.Time = base.Add(time.Duration(i) * time.Second)
		if i%2 == 1 {
			e.Decision, e.Agent, e.Source, e.Category = api.Deny, "other", api.SourceObserver, "process"
		}
		batch = append(batch, e)
	}
	if err := l.AppendBatch(batch); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		f    Filter
		want string
	}{
		{"limit keeps the latest, in order", Filter{Limit: 3}, "[17 18 19]"},
		{"limit above count", Filter{Limit: 100, Since: base.Add(18 * time.Second)}, "[18 19]"},
		{"category", Filter{Category: "process", Limit: 2}, "[17 19]"},
		{"decision", Filter{Decision: api.Allow, Limit: 1}, "[18]"},
		{"agent", Filter{Agent: "other", Limit: 1}, "[19]"},
		{"source", Filter{Source: api.SourceGateway, Limit: 1}, "[18]"},
		{"combined", Filter{Source: api.SourceGateway, Decision: api.Deny}, "[]"},
	} {
		evs, err := Read(dir, tc.f)
		got := make([]any, len(evs))
		for i := range evs {
			got[i] = evs[i].Evidence["n"]
		}
		if err != nil || fmt.Sprint(got) != tc.want {
			t.Errorf("%s: got %v, %v, want %s", tc.name, got, err, tc.want)
		}
	}
}

func TestKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "evidence.key")
	keys := make([]ed25519.PrivateKey, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Go(func() {
			var err error
			if keys[i], err = LoadOrCreateKey(path); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, k := range keys {
		if !k.Equal(keys[0]) {
			t.Fatal("concurrent callers got different keys")
		}
	}
	if des, _ := os.ReadDir(filepath.Dir(path)); len(des) != 1 {
		t.Errorf("leftovers: %v", des)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	link := path + ".link"
	os.Symlink(path, link)
	if _, err := LoadOrCreateKey(link); err == nil {
		t.Error("symlink followed")
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620} {
		os.Chmod(path, mode)
		if _, err := LoadOrCreateKey(path); err == nil {
			t.Errorf("mode %v accepted", mode)
		}
	}
	bad := path + ".bad"
	os.WriteFile(bad, []byte("not a key"), 0o600)
	if _, err := LoadOrCreateKey(bad); err == nil {
		t.Error("garbage accepted")
	}
	if b, _ := os.ReadFile(bad); string(b) != "not a key" {
		t.Error("an unusable key file was overwritten")
	}
}

func TestPrune(t *testing.T) {
	root, k := t.TempDir(), newKey(t)
	outside := t.TempDir()
	make1 := func(dir string, end func(*Log)) {
		l := open(t, dir, k)
		write(t, l, "s", 2)
		end(l)
	}
	closeLog := func(l *Log) { l.Close() }
	make1(filepath.Join(root, "old"), closeLog)
	make1(filepath.Join(root, "crashed"), crash)
	make1(filepath.Join(root, "tampered"), closeLog)
	put(t, filepath.Join(root, "tampered"), lines(t, filepath.Join(root, "tampered"))[:1])
	live := filepath.Join(root, "live")
	make1(live, func(*Log) {})
	make1(filepath.Join(outside, "victim"), closeLog)
	os.Symlink(filepath.Join(outside, "victim"), filepath.Join(root, "link"))
	os.Symlink(filepath.Join(outside, "victim"), filepath.Join(root, "old", "link"))
	os.Mkdir(filepath.Join(root, "unknown"), 0o700)
	os.WriteFile(filepath.Join(root, "unknown", sealName), []byte(`{"version":1,"complete":true}`), 0o600)
	os.WriteFile(filepath.Join(root, "file"), nil, 0o600)

	now := time.Now()
	if got, err := Prune(root, time.Hour, now); err != nil || len(got) != 0 {
		t.Errorf("too young, but removed %v, %v", got, err)
	}
	got, err := Prune(root, time.Hour, now.Add(2*time.Hour))
	if err != nil || len(got) != 1 || got[0] != filepath.Join(root, "old") {
		t.Errorf("removed %v, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(root, "old")); !os.IsNotExist(err) {
		t.Error("old still exists")
	}
	for _, p := range []string{"crashed", "tampered", "live", "link", "unknown", "file"} {
		if _, err := os.Lstat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
	if v := verify(t, filepath.Join(outside, "victim"), k); !v.Valid {
		t.Error("a symlink was followed")
	}
	if _, err := Prune(filepath.Join(root, "link"), 0, now); err == nil {
		t.Error("a symlinked root was accepted")
	}
	if _, err := Prune(root, -time.Hour, now); err == nil {
		t.Error("negative retention accepted")
	}
}
