//go:build integration

package observability

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests need DOCKER_HOST and DOCKER_CONFIG to point at a StairGate VM.

func docker(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errw bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errw
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s: %v\n%s", args[0], err, errw.String())
	}
	return strings.TrimSpace(out.String())
}

type watch struct {
	mu   sync.Mutex
	obs  []*Observation
	bad  int
	done chan error
}

func (w *watch) snapshot() []*Observation {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]*Observation(nil), w.obs...)
}

func setup(t *testing.T) (worker string, w *watch) {
	t.Helper()
	if os.Getenv("DOCKER_HOST") == "" || os.Getenv("DOCKER_CONFIG") == "" {
		t.Skip("DOCKER_HOST and DOCKER_CONFIG are not set")
	}
	docker(t, string(Dockerfile()), "build", "-q", "-t", Image, "-")
	worker = docker(t, "", "run", "-d", "--rm", "--network", "none", "--tmpfs", "/workspace", "debian:trixie-slim", "sleep", "600")
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", worker).Run() })

	cmd := exec.Command("docker", append([]string{"run"}, RunArgs(Image, worker)...)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w = &watch{done: make(chan error, 1)}
	attached := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(nil, MaxLine)
		for sc.Scan() {
			o, err := Parse(sc.Bytes())
			w.mu.Lock()
			if err != nil {
				w.bad++
			} else if o != nil && o.Kind == "attached" {
				close(attached)
			} else if o != nil {
				w.obs = append(w.obs, o)
			}
			w.mu.Unlock()
		}
		w.done <- cmd.Wait()
	}()
	select {
	case <-attached:
	case err := <-w.done:
		t.Fatalf("observer ended before attaching: %v\n%s", err, stderr.String())
	case <-time.After(time.Minute):
		t.Fatal("observer did not attach")
	}
	return worker, w
}

// stop removes the worker and expects the observer to follow by itself.
func stop(t *testing.T, worker string, w *watch) []*Observation {
	t.Helper()
	docker(t, "", "rm", "-f", worker)
	select {
	case err := <-w.done:
		if err != nil {
			t.Errorf("observer exit after the worker's: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("observer outlived the worker's cgroup")
	}
	if w.bad != 0 {
		t.Errorf("%d unparseable lines", w.bad)
	}
	return w.snapshot()
}

func TestObserverSeesEverything(t *testing.T) {
	worker, w := setup(t)
	docker(t, `
cd /workspace
/bin/true
sh -c 'exit 7'
sh -c 'kill -9 $$'
setsid sh -c '(exec /usr/bin/id >/dev/null) & exit 0'
echo data > written
cat written >/dev/null
cat /etc/hostname /proc/1/environ >/dev/null
cat /usr/share/doc/absent 2>/dev/null
ln -s /etc/shadow link; cat link >/dev/null
echo x > "$(printf 'a\nb"c\\\377')"
mv written renamed
rm renamed
mkdir gone; rmdir gone
(: < /dev/tcp/127.0.0.1/9) 2>/dev/null
(: < /dev/tcp/192.0.2.1/443) 2>/dev/null
perl -MSocket=:all -e 'socket(S,AF_UNIX,SOCK_STREAM,0); connect(S,pack_sockaddr_un("/run/none.sock")); connect(S,pack_sockaddr_un("\0abs"));
 socket(T,AF_INET6,SOCK_STREAM,0); connect(T,pack_sockaddr_in6(9,inet_pton(AF_INET6,"::1")));
 $d="x"x200; for(1..6){mkdir $d; chdir $d} open(F,">deep"); print F "x"; close F'
sleep 0.5
true
`, "exec", "-i", worker, "bash")
	obs := stop(t, worker, w)

	const enoent, enetunreach, econnrefused = -2, -101, -111
	by := map[int]*Observation{}
	for _, o := range obs {
		if o.Kind == "exec" {
			by[o.PID] = o
		}
	}
	for name, match := range map[string]func(o *Observation) bool{
		"short exec":  func(o *Observation) bool { return o.Kind == "exec" && o.Path == "/bin/true" && o.Comm == "true" },
		"exit status": func(o *Observation) bool { return o.Kind == "exit" && o.Ret == 7 && o.Flags == 0 },
		"killed":      func(o *Observation) bool { return o.Kind == "exit" && o.Ret == 137 && o.Flags == 9 },
		"setsid":      func(o *Observation) bool { return o.Kind == "exec" && strings.HasSuffix(o.Path, "/setsid") },
		"grandchild":  func(o *Observation) bool { return o.Kind == "exec" && o.Path == "/usr/bin/id" },
		"fork": func(o *Observation) bool {
			return o.Kind == "fork" && by[o.PID] != nil && by[o.PID].Path == "/usr/bin/id"
		},
		"write": func(o *Observation) bool {
			return o.Kind == "open" && o.Path == "/workspace/written" && o.Flags&3 == 1 && o.Ret == 0
		},
		"read": func(o *Observation) bool {
			return o.Kind == "open" && o.Path == "/workspace/written" && o.Flags&3 == 0 && o.Ret == 0
		},
		"etc read":     func(o *Observation) bool { return o.Kind == "open" && o.Path == "/etc/hostname" && o.Ret == 0 },
		"environ read": func(o *Observation) bool { return o.Kind == "open" && o.Path == "/proc/1/environ" },
		"failed open": func(o *Observation) bool {
			return o.Kind == "open" && o.Path == "/usr/share/doc/absent" && o.Ret == enoent
		},
		"link target":  func(o *Observation) bool { return o.Kind == "open" && o.Path == "/etc/shadow" && o.Ret == 0 },
		"hostile name": func(o *Observation) bool { return o.Kind == "open" && o.Path == "/workspace/a\nb\"c\\\xff" },
		"rename": func(o *Observation) bool {
			return o.Kind == "rename" && o.Path == "written" && o.Dest == "renamed" && !o.Truncated
		},
		"unlink": func(o *Observation) bool { return o.Kind == "unlink" && o.Path == "renamed" && o.Ret == 0 },
		"rmdir":  func(o *Observation) bool { return o.Kind == "unlink" && o.Path == "gone" && o.Ret == 0 },
		"refused": func(o *Observation) bool {
			return o.Kind == "connect" && o.Dest == "127.0.0.1:9" && o.Ret == econnrefused
		},
		"unreachable": func(o *Observation) bool {
			return o.Kind == "connect" && o.Dest == "192.0.2.1:443" && o.Ret == enetunreach
		},
		"unix": func(o *Observation) bool {
			return o.Kind == "connect" && o.Dest == "unix:/run/none.sock" && o.Ret == enoent
		},
		"abstract": func(o *Observation) bool {
			return o.Kind == "connect" && o.Dest == "unix:@abs" && o.Ret == econnrefused
		},
		"inet6": func(o *Observation) bool { return o.Kind == "connect" && o.Dest == "[::1]:9" && o.Ret < 0 },
		"long path": func(o *Observation) bool {
			return o.Kind == "open" && o.Truncated && strings.HasSuffix(o.Path, "/deep")
		},
	} {
		n := 0
		for _, o := range obs {
			if match(o) {
				n++
			}
		}
		if n == 0 {
			t.Errorf("not reported: %s", name)
		}
	}
	for _, o := range obs {
		if o.Kind == "lost" {
			t.Errorf("lost %d events", o.Lost)
		}
		if o.Kind == "open" && o.Ret == 0 && o.Flags&3 == 0 && strings.HasPrefix(o.Path, "/usr/lib/") {
			t.Errorf("noise reported: %s", o.Path)
		}
	}
	if t.Failed() {
		for _, o := range obs {
			t.Logf("%s %d %d %q %q %q %#x %d %v", o.Kind, o.PID, o.PPID, o.Comm, o.Path, o.Dest, o.Flags, o.Ret, o.Truncated)
		}
	}
}

func TestObserverLossUnderLoad(t *testing.T) {
	const want = 2000
	worker, w := setup(t)
	docker(t, `for ((i=0;i<2000;i++)); do /bin/true; done; sleep 1; true`, "exec", "-i", worker, "bash")
	obs := stop(t, worker, w)
	counts, lost := map[string]int{}, int64(0)
	for _, o := range obs {
		switch {
		case o.Kind == "lost":
			lost += o.Lost
		case o.Comm == "true", o.Kind == "fork":
			counts[o.Kind]++
		}
	}
	t.Logf("observations %d, of the loop %v, reported lost %d", len(obs), counts, lost)
	for _, kind := range []string{"exec", "fork", "exit"} {
		if counts[kind] < want {
			t.Errorf("%s: %d of %d", kind, counts[kind], want)
		}
	}
	if lost != 0 {
		t.Errorf("lost %d events", lost)
	}
}

func TestObserverRefusesUnknownContainer(t *testing.T) {
	_, _ = setup(t)
	for _, id := range []string{strings.Repeat("0", 64), "abc", "$(id)", ""} {
		out, err := exec.Command("docker", append([]string{"run"}, RunArgs(Image, id)...)...).CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte("stairgate-observer: ")) {
			t.Errorf("%q: err %v, output %s", id, err, out)
		}
	}
}
