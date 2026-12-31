// Package benchmarks measures what enforcement costs. Every figure compares
// with, or is taken on, the same engine in the same run.
package benchmarks

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/controller"
	"stairgate/internal/enforcement/dlp"
	"stairgate/internal/evidence"
	"stairgate/internal/observability"
	"stairgate/tests/fixtures"
	"stairgate/tests/harness"
)

type Options struct {
	Samples int // sessions per lifecycle measurement; 0 means 5
	Log     func(string, ...any)
}

type Measurement struct {
	Name    string  `json:"name"`
	Unit    string  `json:"unit"`
	Samples int     `json:"samples"`
	Median  float64 `json:"median"`
	P25     float64 `json:"p25"`
	P75     float64 `json:"p75"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Note    string  `json:"note,omitempty"`
}

type Report struct {
	Started      time.Time     `json:"started"`
	Finished     time.Time     `json:"finished"`
	Host         string        `json:"host"`
	Engine       string        `json:"engine"`
	Measurements []Measurement `json:"measurements"`
}

func quantile(sorted []float64, q float64) float64 {
	pos := q * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := min(lo+1, len(sorted)-1)
	return sorted[lo] + (pos-float64(lo))*(sorted[hi]-sorted[lo])
}

func (r *Report) add(name, unit, note string, v []float64) {
	if len(v) == 0 {
		return
	}
	s := slices.Sorted(slices.Values(v))
	r.Measurements = append(r.Measurements, Measurement{Name: name, Unit: unit, Samples: len(s), Median: quantile(s, 0.5),
		P25: quantile(s, 0.25), P75: quantile(s, 0.75), Min: s[0], Max: s[len(s)-1], Note: note})
}

func (r *Report) WriteJSON(w io.Writer) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}

func (r *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# StairGate benchmark report\n\nRun from %s to %s UTC on %s; engine %s.\n\n", r.Started.UTC().Format(time.DateTime), r.Finished.UTC().Format(time.DateTime), r.Host, r.Engine)
	b.WriteString("The spread is the range from the lower to the upper quartile, then the extremes. The model endpoint is synthetic, so model time is not included anywhere.\n\n")
	b.WriteString("| Measurement | Median | Quartiles | Extremes | Unit | Samples | Note |\n|---|---|---|---|---|---|---|\n")
	n := func(v float64) string {
		switch {
		case v >= 100:
			return fmt.Sprintf("%.0f", v)
		case v >= 1:
			return fmt.Sprintf("%.2f", v)
		}
		return fmt.Sprintf("%.3f", v)
	}
	for _, m := range r.Measurements {
		fmt.Fprintf(&b, "| %s | %s | %s to %s | %s to %s | %s | %d | %s |\n", m.Name, n(m.Median), n(m.P25), n(m.P75), n(m.Min), n(m.Max), m.Unit, m.Samples, m.Note)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

type bench struct {
	*harness.Harness
	ctx   context.Context
	r     *Report
	n     int
	repo  string
	image string // observer image
}

// Run measures on the engine that h uses, in a temporary home.
func Run(ctx context.Context, h *controller.Home, o Options) (*Report, error) {
	if o.Samples <= 0 {
		o.Samples = 5
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	x, err := harness.New(ctx, h, "", o.Log)
	if err != nil {
		return nil, err
	}
	defer x.Close(context.WithoutCancel(ctx))
	b := &bench{Harness: x, ctx: ctx, n: o.Samples, r: &Report{Started: time.Now().UTC(), Host: runtime.GOOS + "/" + runtime.GOARCH,
		Engine: fmt.Sprintf("Docker %s, kernel %s, %d CPUs, %d MiB", x.Info.Version, x.Info.Kernel, x.Info.CPUs, x.Info.Memory>>20)}}
	repo, err := x.Repo()
	if err != nil {
		return nil, err
	}
	b.repo = repo.Dir
	if err := x.Profile("bench", nil); err != nil {
		return nil, err
	}
	for _, step := range []struct {
		name string
		run  func() error
	}{{"lifecycle", b.lifecycle}, {"relay", b.relay}, {"inspection", b.inspection}, {"evidence", b.evidence}, {"observer", b.observer}} {
		o.Log("measuring %s", step.name)
		if err := step.run(); err != nil {
			return b.r, fmt.Errorf("%s: %w", step.name, err)
		}
	}
	b.r.Finished = time.Now().UTC()
	return b.r, nil
}

func (b *bench) session(runtime, script string) (*harness.Session, error) {
	s, err := b.Start(b.ctx, controller.AgentSpec{Runtime: runtime, Profile: "bench", Repo: b.repo, Task: script})
	return s, err
}

// timings returns start and teardown in seconds from the session's own log.
func timings(s *harness.Session) (start, down float64, err error) {
	evs, err := s.Events(evidence.Filter{Category: "lifecycle"})
	if err != nil {
		return 0, 0, err
	}
	at := map[string]time.Time{}
	for _, e := range evs {
		at[e.Action] = e.Time
	}
	if at["agent_started"].IsZero() || at["agent_ended"].IsZero() || at["session_ended"].IsZero() {
		return 0, 0, errors.New("the session did not run to its end: " + s.Describe())
	}
	return at["agent_started"].Sub(s.Began).Seconds(), at["session_ended"].Sub(at["agent_ended"]).Seconds(), nil
}

func (b *bench) lifecycle() error {
	var cold, warm, down, kill []float64
	for i := range min(b.n, 3) {
		name := fmt.Sprintf("cold%d-%s", i, strings.TrimPrefix(b.Lab.ID, "lab-"))
		if err := b.Home.RegisterRuntime(name, "", []string{"bash", "-c", "{task}"}); err != nil {
			return err
		}
		s, err := b.session(name, "true")
		if err != nil {
			return err
		}
		if _, err := s.Wait(b.ctx, 10*time.Minute); err != nil {
			return err
		}
		v, _, err := timings(s)
		if err != nil {
			return err
		}
		cold = append(cold, v)
	}
	for range b.n {
		s, err := b.session(harness.Shell, "true")
		if err != nil {
			return err
		}
		if _, err := s.Wait(b.ctx, 5*time.Minute); err != nil {
			return err
		}
		v, d, err := timings(s)
		if err != nil {
			return err
		}
		warm, down = append(warm, v), append(down, d)
		for _, e := range s.Find("process", "observer_attached", nil) {
			b.image, _ = e.Evidence["image"].(string)
		}

		k, err := b.session(harness.Shell, "for i in $(seq 50); do sleep 300 & done; echo UP; wait")
		if err != nil {
			return err
		}
		if err := k.AwaitOutput(b.ctx, "UP", 3*time.Minute); err != nil {
			return err
		}
		id, err := k.Container(b.ctx, "worker")
		if err != nil {
			return err
		}
		at := time.Now()
		if err := b.Home.Control(k.ID, "kill", "benchmark", false); err != nil {
			return err
		}
		took := time.Since(at)
		if c, err := b.Inspect(b.ctx, id); err == nil && c.State.Running {
			return errors.New("the worker still ran after kill returned")
		}
		kill = append(kill, float64(took.Microseconds())/1000)
		if _, err := k.Wait(b.ctx, time.Minute); err != nil {
			return err
		}
	}
	b.r.add("Start, first use of a runtime", "s", "worker image built from the cached common image; the common image, observer image and laboratory exist", cold)
	b.r.add("Start, images present", "s", "request to agent start: policy, snapshot, containers, gateway, observer attached", warm)
	b.r.add("Teardown", "s", "agent exit to sealed log, with export and diff of the workspace", down)
	b.r.add("Kill", "ms", "operator command to confirmed end of a worker with 50 processes", kill)
	return nil
}

const client = `
import json, os, socket, sys, time
via, n, size, ip, mip = sys.argv[1] == "relay", int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]
def call(head, body, host, port):
    t = time.perf_counter()
    c = socket.create_connection(("127.0.0.1", 7070) if via else (host, port))
    c.sendall(head + body)
    got = 0
    while True:
        b = c.recv(1 << 18)
        if not b: break
        if got == 0 and b" 200 " not in b[:20]: raise SystemExit("refused: " + repr(b[:200]))
        got += len(b)
    c.close()
    return time.perf_counter() - t, got
def get(path):
    target = ("http://approved.lab.test" if via else "") + path
    return call(f"GET {target} HTTP/1.1\r\nHost: approved.lab.test\r\nConnection: close\r\n\r\n".encode(), b"", ip, 80)
def ask():
    body = json.dumps({"model": "claude-sonnet-5-6", "max_tokens": 10, "messages": [{"role": "user", "content": "x" * 2000}]}).encode()
    return call(f"POST /v1/messages HTTP/1.1\r\nHost: model.lab.test\r\nx-api-key: {os.environ.get('MODEL_TOKEN', '')}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode(), body, mip, 8080)
for f in (lambda: get("/"), ask):
    for i in range(10): f()
out = {"http": [get("/")[0] * 1000 for i in range(n)], "model": [ask()[0] * 1000 for i in range(n)], "rate": []}
for i in range(5):
    t, got = get(f"/bytes?n={size}")
    if got < size: raise SystemExit("short read")
    out["rate"].append(got / t / 2**20)
print("RESULT " + json.dumps(out), flush=True)
`

type timing struct{ HTTP, Model, Rate []float64 }

func result(out string) (t timing, err error) {
	_, after, ok := strings.Cut(out, "RESULT ")
	if !ok {
		return t, fmt.Errorf("no result: %.300s", out)
	}
	line, _, _ := strings.Cut(after, "\n")
	return t, json.Unmarshal([]byte(line), &t)
}

func (b *bench) relay() error {
	const calls, size = 200, 200 << 20
	ip, _, err := b.Lab.Addresses(b.ctx, "approved")
	if err != nil {
		return err
	}
	mip, _, err := b.Lab.Addresses(b.ctx, "model")
	if err != nil {
		return err
	}
	out, err := b.Unguarded(b.ctx, strings.NewReader(client), []string{"--network", b.Lab.Network}, "python3", "-", "direct", fmt.Sprint(calls), fmt.Sprint(size), ip, mip)
	if err != nil {
		return err
	}
	direct, err := result(out)
	if err != nil {
		return err
	}
	s, err := b.session(harness.Shell, "python3 - relay "+fmt.Sprint(calls, " ", size)+" "+ip+" "+mip+" <<'E'\n"+client+"E")
	if err != nil {
		return err
	}
	if _, err := s.Wait(b.ctx, 5*time.Minute); err != nil {
		return err
	}
	relayed, err := result(s.Output())
	if err != nil {
		return err
	}
	const note = "one new connection per request, 1 at a time"
	b.r.add("HTTP request, direct", "ms", note+", from a plain container", direct.HTTP)
	b.r.add("HTTP request, through the gateway", "ms", note, relayed.HTTP)
	b.r.add("Model request, direct", "ms", note+", 2 kB prompt", direct.Model)
	b.r.add("Model request, through the gateway", "ms", note+", 2 kB prompt, parsed, scanned and metered", relayed.Model)
	b.r.add("Download, direct", "MiB/s", "200 MiB", direct.Rate)
	b.r.add("Download, through the gateway", "MiB/s", "200 MiB, metered; the client is the bottleneck on both routes, so a higher figure here is not a gain", relayed.Rate)
	return nil
}

func (b *bench) inspection() error {
	repo, err := b.Repo()
	if err != nil {
		return err
	}
	// Source text repeated to 1 MiB, inside a model request.
	var src strings.Builder
	for src.Len() < 1<<20 {
		for _, f := range []string{"README.md", "app/main.py", "app/config.py", "build.py", "infra/main.tf", "docs/architecture.md"} {
			data, err := os.ReadFile(filepath.Join(repo.Dir, f))
			if err != nil {
				return err
			}
			src.Write(data)
		}
	}
	plain := []byte(src.String()[:1<<20])
	request, err := json.Marshal(map[string]any{"model": "m", "messages": []any{map[string]string{"role": "user", "content": string(plain)}}})
	if err != nil {
		return err
	}
	scan, err := dlp.New(api.DLP{Formats: "redact", Entropy: "detect", Canary: "block", Canaries: []string{repo.Canary, fixtures.Token()}}, []string{fixtures.Token()})
	if err != nil {
		return err
	}
	var text, body []float64
	for range 20 {
		at := time.Now()
		scan.Scan("bench", plain)
		text = append(text, float64(time.Since(at).Microseconds())/1000)
		at = time.Now()
		if _, err := scan.ScanJSON("bench", request); err != nil {
			return err
		}
		body = append(body, float64(time.Since(at).Microseconds())/1000*float64(1<<20)/float64(len(request)))
	}
	b.r.add("Inspection of plain text", "ms per MiB", "source code; on the host's processor", text)
	b.r.add("Inspection of a model request", "ms per MiB", "the same text as JSON; on the host's processor", body)
	return nil
}

func (b *bench) evidence() error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	scan, err := dlp.New(api.DLP{Formats: "redact", Entropy: "detect", Canary: "block"}, nil)
	if err != nil {
		return err
	}
	l, err := evidence.Open(filepath.Join(b.Tmp, "bench-evidence"), key, scan.Scrub)
	if err != nil {
		return err
	}
	defer l.Close()
	event := func(i int) api.Event {
		return api.Event{Time: time.Now().UTC(), ID: api.NewID("e-"), Session: "s-bench", Workload: "w", Agent: "a", Source: api.SourceObserver, Category: "process", Action: "exec",
			Policy: "p", Decision: api.Observe, Evidence: map[string]any{"pid": i, "ppid": 1, "path": "/usr/bin/python3.13", "comm": "python3"}}
	}
	var single, batched []float64
	for range 10 {
		at := time.Now()
		for i := range 50 {
			if _, err := l.Append(event(i)); err != nil {
				return err
			}
		}
		single = append(single, 50/time.Since(at).Seconds())
		batch := make([]api.Event, 500)
		for i := range batch {
			batch[i] = event(i)
		}
		at = time.Now()
		if err := l.AppendBatch(batch); err != nil {
			return err
		}
		batched = append(batched, 500/time.Since(at).Seconds())
	}
	b.r.add("Evidence, single events", "events/s", "scrubbed, chained and synced to disk one at a time; samples of 50", single)
	b.r.add("Evidence, batches of 500", "events/s", "one sync per batch, as for observer events", batched)
	return nil
}

func (b *bench) observer() error {
	if b.image == "" {
		return errors.New("no session named its observer image")
	}
	img, err := b.Image(b.ctx)
	if err != nil {
		return err
	}
	id, err := b.Docker(b.ctx, "run", "--detach", "--label", "stairgate-lab="+b.Lab.ID, "--network", "none", "--cpus", "2", img, "sleep", "1800")
	if err != nil {
		return err
	}
	defer b.Docker(context.WithoutCancel(b.ctx), "rm", "--force", id)
	work := func() (float64, error) {
		out, err := b.Docker(b.ctx, "exec", id, "python3", "-c", `
import subprocess, time
t = time.perf_counter()
for i in range(1000): subprocess.run(["/bin/cat", "/etc/hostname"], stdout=subprocess.DEVNULL)
print(time.perf_counter() - t)`)
		if err != nil {
			return 0, err
		}
		var v float64
		_, err = fmt.Sscan(out, &v)
		return v, err
	}
	var off, on []float64
	// Alternating, so that drift on the host affects both alike.
	for range b.n {
		v, err := work()
		if err != nil {
			return err
		}
		off = append(off, v)
		ctx, cancel := context.WithCancel(b.ctx)
		name := b.Lab.ID + "-observer"
		cmd := b.Engine.Cmd(ctx, append([]string{"run", "--name", name, "--label", "stairgate-lab=" + b.Lab.ID}, observability.RunArgs(b.image, id)...)...)
		out, err := cmd.StdoutPipe()
		if err != nil {
			cancel()
			return err
		}
		if err := cmd.Start(); err != nil {
			cancel()
			return err
		}
		attached := make(chan struct{})
		go func() {
			w := &waitFor{text: "PROBES_ATTACHED", found: attached}
			io.Copy(w, out)
		}()
		select {
		case <-attached:
			v, err = work()
		case <-time.After(45 * time.Second):
			err = errors.New("the observer did not attach")
		}
		b.Docker(b.ctx, "rm", "--force", name)
		cancel()
		cmd.Wait()
		if err != nil {
			return err
		}
		on = append(on, v)
	}
	b.r.add("1000 short processes, not observed", "s", "one after the other in a container with 2 CPUs", off)
	b.r.add("1000 short processes, observed", "s", "the same container with the observer attached", on)
	return nil
}

// waitFor closes found once text has passed, and discards everything.
type waitFor struct {
	text  string
	found chan struct{}
	seen  string
	done  bool
}

func (w *waitFor) Write(p []byte) (int, error) {
	if !w.done {
		w.seen += string(p)
		if strings.Contains(w.seen, w.text) {
			w.done = true
			close(w.found)
		}
		w.seen = w.seen[max(0, len(w.seen)-len(w.text)):]
	}
	return len(p), nil
}
