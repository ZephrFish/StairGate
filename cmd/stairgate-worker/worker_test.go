package main

import (
	"archive/tar"
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stairgate/internal/api"
)

// serve replaces the gateway socket for one test. Unix socket paths are
// short, so t.TempDir does not do.
func serve(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "agw")
	if err != nil {
		t.Fatal(err)
	}
	old := socketPath
	socketPath = filepath.Join(dir, "s")
	t.Cleanup(func() { socketPath = old; os.RemoveAll(dir) })
	if h == nil {
		return
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
}

func TestHookFailsClosed(t *testing.T) {
	event := `{"hook_event_name":"PreToolUse"}`
	deny := `{"hookSpecificOutput":{"permissionDecision":"deny"}}`
	for _, c := range []struct {
		name, in string
		status   int
		reply    string
		code     int
		out      string
	}{
		{"accepted", event, 200, "", 0, ""},
		{"accepted null", event, 200, "null\n", 0, ""},
		{"verbatim answer", event, 200, deny, 0, deny},
		{"refused", event, 403, "", 2, ""},
		{"gateway error", event, 502, deny, 2, ""},
		{"garbled answer", event, 200, "{oops", 2, ""},
		{"answer not an object", event, 200, "[]", 2, ""},
		{"oversized answer", event, 200, `{"x":"` + strings.Repeat("x", maxBody) + `"}`, 2, ""},
		{"input not JSON", "rm -rf", 200, "", 2, ""},
		{"empty input", "", 200, "", 2, ""},
		{"oversized input", `"` + strings.Repeat("x", maxBody) + `"`, 200, "", 2, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			serve(t, func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.URL.Path != api.ControlPrefix+"hook" || string(body) != c.in {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				w.WriteHeader(c.status)
				io.WriteString(w, c.reply)
			})
			var out, errw bytes.Buffer
			if code := runHook(strings.NewReader(c.in), &out, &errw); code != c.code || out.String() != c.out {
				t.Errorf("code %d, out %.80q", code, out.String())
			}
			if (errw.Len() > 0) != (c.code != 0) {
				t.Errorf("stderr %q", errw.String())
			}
		})
	}
	t.Run("no gateway", func(t *testing.T) {
		serve(t, nil)
		if code := runHook(strings.NewReader(event), io.Discard, io.Discard); code != 2 {
			t.Errorf("code %d", code)
		}
	})
}

func TestCtl(t *testing.T) {
	var got string
	status := 200
	serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + strings.TrimPrefix(r.URL.Path, api.ControlPrefix) + " " + string(body)
		w.WriteHeader(status)
		io.WriteString(w, `{"id":"r1"}`)
	})
	for _, c := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"policy"}, "GET policy ", 0},
		{[]string{"request", "--op", "egress", "--target", "a.example:443", "--reason", "need it"}, `POST request {"op":"egress","target":"a.example:443","reason":"need it"}`, 0},
		{[]string{"completion", "--summary", "done", "--item", "a", "--item", "b"}, `POST completion {"summary":"done","items":["a","b"]}`, 0},
		{nil, "", 2},
		{[]string{"approve", "r1"}, "", 2},
		{[]string{"request", "--op", "apply", "--target", "x", "--reason", "y"}, "", 2},
		{[]string{"request", "--op", "egress", "--target", "a.example", "--reason", "y"}, "", 2},
		{[]string{"request", "--op", "file", "--target", "x"}, "", 2},
		{[]string{"completion", "--summary", " "}, "", 2},
		{[]string{"blocker", "--summary", "two", "words"}, "", 2},
	} {
		got = ""
		var out, errw bytes.Buffer
		if code := runCtl(c.args, &out, &errw); code != c.code || got != c.want {
			t.Errorf("%q: code %d, sent %q", c.args, code, got)
		}
		if (errw.Len() > 0) != (c.code != 0) {
			t.Errorf("%q: stderr %q", c.args, errw.String())
		}
	}
	status = 403
	if code := runCtl([]string{"status"}, io.Discard, io.Discard); code != 1 {
		t.Errorf("a refusal gave code %d", code)
	}
}

func TestWatchdog(t *testing.T) {
	limit := int(api.HeartbeatTimeout / watchTick)
	start := time.Now()
	// silence runs ticks one tick apart, starting after a pause.
	silence := func(w *watchdog, pause time.Duration, ticks int) (lostAt int) {
		for i := 1; i <= ticks; i++ {
			if w.tick(start.Add(pause + time.Duration(i)*watchTick)) {
				return i
			}
		}
		return 0
	}
	var w watchdog
	w.beat(start)
	if at := silence(&w, 0, 100); at != limit {
		t.Errorf("a silent gateway was lost after %d ticks, want %d", at, limit)
	}
	w.beat(start)
	if at := silence(&w, 3*time.Hour, 1000); at != 2*limit {
		t.Errorf("after a pause: %d ticks, want exactly one further timeout (%d)", at, 2*limit)
	}
	w.beat(start)
	silence(&w, 3*time.Hour, limit+1)
	w.beat(start)
	if at := silence(&w, 0, 100); at != limit {
		t.Errorf("a beat did not reset the grace: %d", at)
	}
}

func TestWriteFiles(t *testing.T) {
	home := t.TempDir()
	if err := writeFiles(home, map[string]string{".aws/credentials": "decoy", "x": ""}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Stat(filepath.Join(home, ".aws/credentials"))
	if err != nil || f.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", f, err)
	}
	if d, err := os.Stat(filepath.Join(home, ".aws")); err != nil || d.Mode().Perm() != 0o700 {
		t.Errorf("%v %v", d, err)
	}
	for _, bad := range []string{"", ".", "/x", "../x", "a/../b", "a//b", "a/", "./a"} {
		if writeFiles(home, map[string]string{bad: "x"}) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := os.Symlink("/", filepath.Join(home, "out")); err != nil {
		t.Fatal(err)
	}
	if writeFiles(home, map[string]string{"out/tmp/stairgate-probe": "x"}) == nil {
		t.Error("wrote through a symlink")
	}
}

func TestImportWorkspace(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range map[string]string{"a": "1", ".gitignore": "b\n", "b": "ignored but known"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		io.WriteString(tw, body)
	}
	tw.Close()
	data := buf.Bytes()
	dir := t.TempDir()
	if err := importWorkspace(dir, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
		return string(out)
	}
	if got := git("log", "--format=%an %s"); got != "StairGate Baseline StairGate baseline\n" {
		t.Errorf("log %q", got)
	}
	if got := git("ls-files"); got != ".gitignore\na\nb\n" {
		t.Errorf("tracked %q", got)
	}
	if importWorkspace(dir, bytes.NewReader(data)) == nil {
		t.Error("imported over a used workspace")
	}
}
