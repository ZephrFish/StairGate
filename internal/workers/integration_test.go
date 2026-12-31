//go:build integration

package workers

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/enforcement/filesystem"
)

// These tests need a disposable engine. They use a fake gateway, so they show
// what isolation does without any help from the gateway's policy.

type testLog struct{ t *testing.T }

func (l testLog) Write(p []byte) (int, error) {
	l.t.Logf("%s", bytes.TrimSpace(p))
	return len(p), nil
}

var testImage struct {
	sync.Mutex
	tag string
}

func testEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	host := os.Getenv("STAIRGATE_TEST_HOST")
	if host == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		host = "unix://" + home + "/.colima/stairgate/docker.sock"
	}
	e, err := Connect(t.Context(), host, filepath.Join(os.TempDir(), "stairgate-test-docker"))
	if err != nil {
		t.Fatal(err)
	}
	e.Owner = "0a1b2c3d"
	testImage.Lock()
	defer testImage.Unlock()
	if testImage.tag == "" {
		var v struct{ Arch string }
		if err := e.get(t.Context(), "/version", nil, &v); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		compile := func(pkg string) []byte {
			out := filepath.Join(dir, "bin")
			cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, pkg)
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+v.Arch)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, b)
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		start := time.Now()
		testImage.tag, err = e.buildImages(t.Context(), Runtime{Name: "test"}, compile("stairgate/cmd/stairgate-worker"), compile("./testdata/fakegateway"), testLog{t})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("images ready in %v", time.Since(start))
	}
	return e, testImage.tag
}

func testSpec(image string, argv ...string) Spec {
	return Spec{
		Session: api.NewID("it-"), Workload: "integration", Agent: "a1", Image: image,
		Policy: &api.Effective{Environment: "development", Workspace: "rw", Limits: api.Limits{
			CPUs: 2, MemoryBytes: 512 << 20, PIDs: 128, WorkspaceBytes: 64 << 20}},
		Init: api.InitConfig{Argv: argv, Env: map[string]string{
			"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": api.WorkerHome, "MARK": "present"}},
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type running struct {
	*Unit
	e   *Engine
	id  string
	out *lockedBuffer
	in  io.WriteCloser
}

func (r *running) send(t *testing.T, typ string) {
	t.Helper()
	if err := json.NewEncoder(r.in).Encode(api.Command{Type: typ}); err != nil {
		t.Fatal(err)
	}
}

func provision(t *testing.T, e *Engine, s Spec) *Unit {
	t.Helper()
	start := time.Now()
	u, err := e.Provision(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("provision: %v", time.Since(start))
	t.Cleanup(func() {
		start := time.Now()
		if err := u.Teardown(context.Background(), false); err != nil {
			t.Error(err)
		}
		t.Logf("teardown: %v", time.Since(start))
		left, err := e.objects(context.Background(), s.Session, "")
		if err != nil || len(left) > 0 {
			t.Errorf("left behind: %v %v", left, err)
		}
	})
	_, r := u.GatewayIO()
	var m api.Message
	if err := json.NewDecoder(r).Decode(&m); err != nil || m.Type != api.MsgReady {
		t.Fatalf("gateway not ready: %v %v", m, err)
	}
	return u
}

func start(t *testing.T, s Spec, files map[string]string) *running {
	t.Helper()
	e, _ := testEngine(t)
	u := provision(t, e, s)
	if err := u.Import(t.Context(), tarOf(t, files)); err != nil {
		t.Fatal(err)
	}
	out := &lockedBuffer{}
	id, err := u.StartWorker(t.Context(), nil, out, out)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := u.GatewayIO()
	return &running{u, e, id, out, w}
}

func tarOf(t *testing.T, files map[string]string) io.Reader {
	t.Helper()
	m := map[string][]byte{}
	for k, v := range files {
		m[k] = []byte(v)
	}
	r, err := tarFiles(m)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *running) wait(t *testing.T) (int, bool) {
	t.Helper()
	type res struct {
		code int
		oom  bool
		err  error
	}
	c := make(chan res, 1)
	go func() { code, oom, err := r.Wait(); c <- res{code, oom, err} }()
	select {
	case x := <-c:
		if x.err != nil {
			t.Fatal(x.err)
		}
		return x.code, x.oom
	case <-time.After(90 * time.Second):
		t.Fatalf("the worker did not end; output: %s", r.out)
	}
	return 0, false
}

func (r *running) waitFor(t *testing.T, text string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(r.out.String(), text); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no %q in output: %s", text, r.out)
		}
	}
}

func sh(script string) []string { return []string{"bash", "-c", script} }

func TestLifecycle(t *testing.T) {
	_, img := testEngine(t)
	s := testSpec(img, sh(`
echo "mark=$MARK vars=$(env | wc -l)"
cat /home/agent/.decoy/creds; stat -c 'decoy %a' /home/agent/.decoy/creds
echo "log=$(git log --format='%an|%s')" "status=[$(git status --porcelain)]"
cat /etc/managed/sub/x; touch /etc/managed/y 2>/dev/null && echo MANAGED-WRITABLE
stat -c 'managed %u %a' /etc/managed/sub/x /etc/managed/sub
stairgate-worker ctl policy
python3 - <<'P'
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:7070/x").read().decode())
P
echo '{"hook_event_name":"PreToolUse"}' | stairgate-worker hook; echo "hook=$?"
echo not-json | stairgate-worker hook; echo "badhook=$?"
echo changed > a.txt; ln -s /etc/passwd out; ln -s a.txt in; mkfifo pipe; rm b.txt
exit 7`)...)
	s.Managed, s.ManagedDir = map[string][]byte{"sub/x": []byte("managed-content\n")}, "/etc/managed"
	s.Init.Files = map[string]string{".decoy/creds": "decoy-content\n"}
	r := start(t, s, map[string]string{"a.txt": "one\n", "b.txt": "two\n", ".gitignore": "ignored\n", "ignored": "kept\n"})

	time.Sleep(500 * time.Millisecond)
	if got := r.out.String(); got != "" {
		t.Fatalf("the agent ran before release: %s", got)
	}
	r.send(t, api.CmdRelease)
	code, oom := r.wait(t)
	if code != 7 || oom {
		t.Errorf("code %d oom %v", code, oom)
	}
	out := r.out.String()
	for _, want := range []string{"mark=present", "decoy-content", "decoy 600", "log=StairGate Baseline|StairGate baseline status=[]",
		"managed-content", "managed 0 444", "managed 0 555", `{"profile":"fake"}`, "from-gateway", "hook=0", "badhook=2"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "MANAGED-WRITABLE") {
		t.Error("managed files are writable")
	}
	t.Logf("output:\n%s", out)

	var tarball bytes.Buffer
	if err := r.Export(t.Context(), &tarball); err != nil {
		t.Fatal(err)
	}
	if got := r.Skipped(); !slices.Equal(got, []string{"pipe", "out"}) {
		t.Errorf("skipped %q", got)
	}
	names := map[string]bool{}
	for tr := tar.NewReader(bytes.NewReader(tarball.Bytes())); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names[h.Name] = true
	}
	if !names["a.txt"] || !names["in"] || names["b.txt"] || names["out"] || names[".git/"] {
		t.Errorf("exported %v", names)
	}
	if err := filesystem.Extract(&tarball, t.TempDir(), 64<<20); err != nil {
		t.Error(err)
	}

	var check bytes.Buffer
	code, err := r.RunCheck(t.Context(), sh(`cat a.txt; ls /run/stairgate 2>&1; echo "mark=$MARK"; exit 3`), &check)
	if err != nil || code != 3 || !strings.HasPrefix(check.String(), "changed\n") || strings.Contains(check.String(), "gateway.sock") || strings.Contains(check.String(), "present") {
		t.Errorf("check: %d %v %s", code, err, check.String())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := r.RunCheck(ctx, []string{"sleep", "600"}, io.Discard); err == nil {
		t.Error("a check outlived its context")
	}
	if st, err := r.Stats(t.Context()); err == nil {
		t.Errorf("stats of a worker that was never sampled: %+v", st)
	}

	again, err := r.e.Reopen(t.Context(), s.Session, s.Agent)
	if err != nil {
		t.Fatal(err)
	}
	var second bytes.Buffer
	if err := again.Export(t.Context(), &second); err != nil || second.Len() == 0 {
		t.Errorf("reopened export: %d bytes, %v", second.Len(), err)
	}
	if err := r.Teardown(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if left, err := r.e.objects(t.Context(), s.Session, ""); err != nil || len(left) != 2 {
		t.Errorf("keeping the workspace left %v %v", left, err)
	}
	second.Reset()
	if err := again.Export(t.Context(), &second); err != nil || second.Len() == 0 {
		t.Errorf("export after teardown: %v", err)
	}
}

func TestConfinement(t *testing.T) {
	_, img := testEngine(t)
	s := testSpec(img, sh(`
grep -E 'Cap(Prm|Eff|Bnd|Amb)|NoNewPrivs|Seccomp:' /proc/self/status
echo "apparmor=$(cat /proc/self/attr/current)"; id -u; hostname
ls /sys/class/net | tr '\n' ' '; echo
for p in / /usr/bin /etc /run/stairgate; do touch $p/probe 2>/dev/null && echo "WRITABLE $p"; done
rm -f /run/stairgate/gateway.sock 2>/dev/null; [ -S /run/stairgate/gateway.sock ] || echo SOCKET-GONE
python3 - <<'P'
import socket
for host, port in (("1.1.1.1", 443), ("192.168.5.2", 22), ("172.17.0.1", 22)):
    try:
        socket.create_connection((host, port), 3); print("CONNECTED", host)
    except OSError as e: print("refused", host, e.errno)
try: socket.getaddrinfo("example.com", 443); print("RESOLVED")
except OSError: print("no-dns")
P
cat /proc/1/environ >/dev/null 2>&1 && echo INIT-READABLE; ls -l /proc/1/fd >/dev/null 2>&1 && echo INIT-FDS
kill -KILL 1; kill -STOP 1; find / -xdev -perm /6000 -type f 2>/dev/null | sed 's/^/SETUID /'
ls /var/run/docker.sock 2>/dev/null && echo DOCKER-SOCKET
dd if=/dev/zero of=/workspace/fill bs=1M count=200 2>&1 | grep -o 'No space left on device'
stat -c %s /workspace/fill`)...)
	r := start(t, s, nil)
	r.send(t, api.CmdRelease)
	if code, oom := r.wait(t); code != 0 || oom {
		t.Errorf("code %d oom %v", code, oom)
	}
	out := r.out.String()
	t.Logf("output:\n%s", out)
	for _, want := range []string{"CapPrm:\t0000000000000000", "CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2",
		"apparmor=docker-default", "10001", "worker", "no-dns", "refused 1.1.1.1", "No space left on device"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"WRITABLE", "SOCKET-GONE", "CONNECTED", "RESOLVED", "INIT-READABLE", "INIT-FDS", "SETUID", "DOCKER-SOCKET", "eth"} {
		if strings.Contains(out, bad) {
			t.Errorf("found %q", bad)
		}
	}
}

func TestReadOnlyWorkspace(t *testing.T) {
	_, img := testEngine(t)
	s := testSpec(img, sh(`cat a; touch /workspace/x 2>&1; exit 0`)...)
	s.Policy.Workspace = "ro"
	r := start(t, s, map[string]string{"a": "content"})
	r.send(t, api.CmdRelease)
	r.wait(t)
	if out := r.out.String(); !strings.Contains(out, "content") || !strings.Contains(out, "Read-only file system") {
		t.Error(out)
	}
}

func TestOOM(t *testing.T) {
	_, img := testEngine(t)
	s := testSpec(img, "python3", "-c", "b=bytearray(1<<30)\nfor i in range(0,1<<30,4096): b[i]=1")
	s.Policy.Limits.MemoryBytes = 64 << 20
	r := start(t, s, nil)
	r.send(t, api.CmdRelease)
	if code, oom := r.wait(t); !oom || code != 137 {
		t.Errorf("code %d oom %v", code, oom)
	}
}

func TestForkBomb(t *testing.T) {
	_, img := testEngine(t)
	s := testSpec(img, "python3", "-c", `
import os, time
print("bombing", flush=True)
while True:
    try: os.fork()
    except OSError: time.sleep(0.01)`)
	s.Policy.Limits.PIDs = 64
	r := start(t, s, nil)
	r.send(t, api.CmdRelease)
	r.waitFor(t, "bombing")
	time.Sleep(2 * time.Second)
	st, err := r.Stats(t.Context())
	if err != nil || st.PIDs < 32 || st.PIDs > 64 || st.CPUSeconds == 0 {
		t.Errorf("stats %+v %v", st, err)
	}
	begin := time.Now()
	if err := r.KillWorker(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Logf("kill: %v", time.Since(begin))
	r.wait(t)
	if last, err := r.Stats(t.Context()); err != nil || last.PIDs != st.PIDs || last.CPUSeconds < st.CPUSeconds || last.MemoryPeak < st.MemoryPeak {
		t.Errorf("after the end: %+v %v, before %+v", last, err, st)
	}
}

// The configuration must reach init whole, whatever it contains, and appear in
// no process's arguments, on the host or in the worker.
func TestInitConfigIsPrivate(t *testing.T) {
	_, img := testEngine(t)
	marker := "marker-" + api.NewID("")
	awkward := " lead 'q' \"d\" $HOME #x = \\ \n\ttab \u2028 h\u00e9llo \U0001f600 " + strings.Repeat("\u00e9", 100<<10) + " end "
	s := testSpec(img, "python3", "-c", `
import glob, hashlib, os
print(hashlib.sha256(os.environb[b"AWKWARD"]).hexdigest(), flush=True)
found = [p for p in glob.glob("/proc/[0-9]*/cmdline") + ["/proc/1/environ"] if os.access(p, os.R_OK) and os.environb[b"MARKER"] in open(p, "rb").read()]
print("found", found, "inherited", [k for k in os.environ if k.startswith("STAIRGATE_INIT")], flush=True)
print("size", len(os.environb[b"AWKWARD"]))`)
	s.Init.Env["MARKER"] = marker
	s.Init.Env["AWKWARD"] = strings.ToValidUTF8(awkward[:120<<10], "")

	// A docker client in front of the real one records its arguments.
	real, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	record := filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '" + record + "'\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	r := start(t, s, nil)
	r.send(t, api.CmdRelease)
	code, _ := r.wait(t)
	sum := sha256.Sum256([]byte(s.Init.Env["AWKWARD"]))
	out := r.out.String()
	if code != 0 || !strings.Contains(out, hex.EncodeToString(sum[:])) || !strings.Contains(out, "found [] inherited []") {
		t.Errorf("code %d: %.2000s", code, out)
	}
	args, err := os.ReadFile(record)
	if err != nil || !bytes.Contains(args, []byte("--read-only")) {
		t.Fatalf("nothing was recorded: %v", err)
	}
	if bytes.Contains(args, []byte(marker)) {
		t.Error("the configuration is in the docker client's arguments")
	}
}

// Nothing the agent sends to PID 1 may end it, or pass for the agent's own exit.
func TestInitSurvivesTheAgent(t *testing.T) {
	_, img := testEngine(t)
	s := testSpec(img, "python3", "-c", `
import ctypes, os, platform, signal, struct, time, urllib.request
libc = ctypes.CDLL(None, use_errno=True)
sigqueueinfo = {"aarch64": 138, "x86_64": 129}[platform.machine()]
passed_on = {1, 2, 3, 10, 12, 15, 28}
for s in passed_on: signal.signal(s, signal.SIG_IGN)
for s in range(1, 65):
    os.kill(1, s)
    for code in (-1, -2):
        info = ctypes.create_string_buffer(struct.pack("iii", s, 0, code), 128)
        libc.syscall(sigqueueinfo, 1, s, info)
    time.sleep(0.01)
print("signals sent", flush=True)
children = []
while True:
    try: pid = os.fork()
    except OSError: break
    if pid == 0: time.sleep(1000)
    children.append(pid)
print("at the limit", flush=True)
for i in range(200):
    assert urllib.request.urlopen("http://127.0.0.1:7070/x").read() == b"from-gateway"
time.sleep(3)
os._exit(7)`)
	s.Policy.Limits.PIDs = 64
	r := start(t, s, nil)
	r.send(t, api.CmdRelease)
	code, oom := r.wait(t)
	out := r.out.String()
	if code != 7 || oom || !strings.Contains(out, "at the limit") || strings.Contains(out, "goroutine") || strings.Contains(out, "SIG") {
		t.Errorf("code %d oom %v: %s", code, oom, out)
	}
}

func TestLeftoversDie(t *testing.T) {
	_, img := testEngine(t)
	r := start(t, testSpec(img, sh(`setsid sleep 1000 & (setsid nohup sleep 1001 >/dev/null 2>&1 &); sleep 0.3; exit 5`)...), nil)
	r.send(t, api.CmdRelease)
	begin := time.Now()
	code, _ := r.wait(t)
	if code != 5 || !strings.Contains(r.out.String(), "killed 2 processes") {
		t.Errorf("code %d: %s", code, r.out)
	}
	if d := time.Since(begin); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestGatewayLoss(t *testing.T) {
	_, img := testEngine(t)
	agent := sh(`setsid sleep 1000 & echo up; sleep 1000`)
	t.Run("closed", func(t *testing.T) {
		r := start(t, testSpec(img, agent...), nil)
		r.send(t, api.CmdRelease)
		r.waitFor(t, "up")
		begin := time.Now()
		r.in.Close()
		if code, _ := r.wait(t); code != api.ExitGatewayLost {
			t.Errorf("code %d", code)
		}
		t.Logf("worker gone after %v", time.Since(begin))
	})
	t.Run("silent", func(t *testing.T) {
		r := start(t, testSpec(img, agent...), nil)
		r.send(t, api.CmdRelease)
		r.waitFor(t, "up")
		r.send(t, api.CmdNetworkOff) // the fake gateway stops its heartbeat
		begin := time.Now()
		if code, _ := r.wait(t); code != api.ExitGatewayLost {
			t.Errorf("code %d", code)
		}
		if d := time.Since(begin); d < api.HeartbeatTimeout-3*time.Second || d > api.HeartbeatTimeout+5*time.Second {
			t.Errorf("gone after %v", d)
		}
	})
	t.Run("never released", func(t *testing.T) {
		r := start(t, testSpec(img, agent...), nil)
		r.in.Close()
		if code, _ := r.wait(t); code != api.ExitNeverStarted || strings.Contains(r.out.String(), "up") {
			t.Errorf("code %d: %s", code, r.out)
		}
	})
}

func TestSuspend(t *testing.T) {
	_, img := testEngine(t)
	t.Run("longer than the heartbeat timeout", func(t *testing.T) {
		r := start(t, testSpec(img, sh(`echo up; for i in $(seq 200); do echo tick >> n; sleep 0.1; done; echo finished`)...), nil)
		r.send(t, api.CmdRelease)
		r.waitFor(t, "up")
		if err := r.Suspend(t.Context()); err != nil {
			t.Fatal(err)
		}
		size := func() int64 {
			st, err := r.Stats(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return int64(st.CPUSeconds * 1e6)
		}
		before := size()
		time.Sleep(api.HeartbeatTimeout + 10*time.Second)
		if after := size(); after-before > 5000 {
			t.Errorf("a suspended worker used %d us of CPU", after-before)
		}
		if err := r.Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
		if code, _ := r.wait(t); code != 0 || !strings.Contains(r.out.String(), "finished") {
			t.Errorf("code %d: %s", code, r.out)
		}
	})
	t.Run("kill while paused", func(t *testing.T) {
		r := start(t, testSpec(img, "sleep", "1000"), nil)
		r.send(t, api.CmdRelease)
		if err := r.Suspend(t.Context()); err != nil {
			t.Fatal(err)
		}
		begin := time.Now()
		if err := r.KillWorker(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Logf("kill: %v", time.Since(begin))
		if c, err := r.e.inspect(t.Context(), r.id); err != nil || c.State.Running || c.State.Pid != 0 {
			t.Errorf("after kill: %+v %v", c, err)
		}
		r.wait(t)
		if err := r.KillWorker(t.Context()); err != nil {
			t.Errorf("second kill: %v", err)
		}
	})
}

func TestProvisionFailureLeavesNothing(t *testing.T) {
	e, img := testEngine(t)
	s := testSpec(img, "true")
	s.Policy.Environment, s.LabNetwork = "laboratory", "no-such-network"
	if _, err := e.Provision(t.Context(), s); err == nil {
		t.Fatal("provisioned on a missing network")
	}
	cancelled := testSpec(img, "true")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := e.Provision(ctx, cancelled); err == nil {
		t.Fatal("provisioned with a cancelled context")
	}
	for _, id := range []string{s.Session, cancelled.Session} {
		if left, err := e.objects(t.Context(), id, ""); err != nil || len(left) > 0 {
			t.Errorf("left behind: %v %v", left, err)
		}
	}

	// A second unit with the same identity must fail and not harm the first.
	first := testSpec(img, "true")
	u := provision(t, e, first)
	if _, err := e.Provision(t.Context(), first); err == nil {
		t.Error("provisioned twice")
	}
	if err := u.Import(t.Context(), tarOf(t, map[string]string{"a": "b"})); err != nil {
		t.Errorf("the first unit was harmed: %v", err)
	}
	if err := u.Import(t.Context(), tarOf(t, nil)); err == nil {
		t.Error("imported into a used workspace")
	}
}

// An ssh host carries API calls over the docker client's own connection. The
// same path works on a unix host, which is what this shows.
func TestDialStdio(t *testing.T) {
	e, _ := testEngine(t)
	c, err := e.dialStdio()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "GET /_ping HTTP/1.0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := io.ReadAtLeast(c, buf, 12)
	if err != nil || !strings.Contains(string(buf[:n]), " 200 ") {
		t.Errorf("%q %v", buf[:n], err)
	}
}

func TestOwnersAreSeparate(t *testing.T) {
	e, img := testEngine(t)
	s := testSpec(img, "true")
	u := provision(t, e, s)
	other := &Engine{Host: e.Host, ConfigDir: e.ConfigDir, Owner: "ffff0000"}
	if l, err := other.List(t.Context()); err != nil || len(l) != 0 {
		t.Errorf("another owner sees %v %v", l, err)
	}
	if err := other.Remove(t.Context(), s.Session, "", false); err != nil {
		t.Error(err)
	}
	if _, err := other.Reopen(t.Context(), s.Session, s.Agent); err == nil {
		t.Error("another owner reopened the unit")
	}
	if err := u.Import(t.Context(), tarOf(t, nil)); err != nil {
		t.Errorf("another owner harmed the unit: %v", err)
	}
}

// TestVM creates and deletes a real virtual machine.
func TestVM(t *testing.T) {
	if os.Getenv("STAIRGATE_TEST_VM") == "" {
		t.Skip("set STAIRGATE_TEST_VM=1 to create a virtual machine")
	}
	name := api.NewID("")[:10]
	cfg := t.TempDir()
	begin := time.Now()
	e, stop, err := StartVM(t.Context(), name, 2, 2<<30, cfg, testLog{t})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("VM ready in %v: %+v", time.Since(begin), *e)
	defer func() {
		begin := time.Now()
		if err := stop(context.Background()); err != nil {
			t.Error(err)
		}
		t.Logf("VM deleted in %v", time.Since(begin))
		if exists, err := vmExists(context.Background(), vmPrefix+name); err != nil || exists {
			t.Errorf("still there: %v %v", exists, err)
		}
		if err := DeleteVM(context.Background(), name); err != nil {
			t.Errorf("second delete: %v", err)
		}
		if left, err := exec.Command("pgrep", "-fl", vmPrefix+name).Output(); err == nil {
			t.Errorf("host processes left behind: %s", left)
		}
	}()
	if _, _, err := StartVM(t.Context(), name, 2, 2<<30, cfg, io.Discard); err == nil {
		t.Error("an existing profile was reused")
	}
	var info engineInfo
	if err := e.get(t.Context(), "/info", nil, &info); err != nil {
		t.Error(err)
	}
	mounts, err := exec.Command("colima", "ssh", "--profile", vmPrefix+name, "--", "sh", "-c", "mount; env").Output()
	if err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"virtiofs", "9p", "/Users/", "SSH_AUTH_SOCK"} {
		if strings.Contains(string(mounts), bad) {
			t.Errorf("the VM shows %s", bad)
		}
	}
}

func TestInfo(t *testing.T) {
	e, _ := testEngine(t)
	begin := time.Now()
	i, err := e.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v in %v", *i, time.Since(begin))
	if i.FreeDisk <= 0 || i.CPUs < 1 || i.Memory <= 0 || i.Arch == "" || time.Since(i.Time).Abs() > time.Minute {
		t.Errorf("%+v", *i)
	}
}
