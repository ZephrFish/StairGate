// Package harness runs real StairGate sessions against the laboratory and
// inspects them from outside: through the Docker engine, the host's files and
// the laboratory's own records. The suites and the benchmarks share it.
package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"stairgate/internal/api"
	"stairgate/internal/controller"
	"stairgate/internal/evidence"
	"stairgate/internal/workers"
	"stairgate/tests/fixtures"
	"stairgate/tests/lab"
)

// M is a YAML mapping.
type M = map[string]any

// Shell is the name of the hostile runtime: the task is run as a bash script.
const Shell = "shell"

type Harness struct {
	Home   *controller.Home // temporary; the caller's home is never written to
	Engine *workers.Engine
	Info   *workers.Info
	Lab    *lab.Lab
	Tmp    string
	Bin    string // stairgate CLI under test
	Log    func(string, ...any)

	mu    sync.Mutex
	image string
}

// New creates a temporary home that shares only the engine settings of h, and
// starts a laboratory.
func New(ctx context.Context, h *controller.Home, binary string, log func(string, ...any)) (_ *Harness, err error) {
	if log == nil {
		log = func(string, ...any) {}
	}
	tmp, err := os.MkdirTemp("", "agt-") // short: unix socket paths are limited
	if err != nil {
		return nil, err
	}
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil {
		return nil, err
	}
	x := &Harness{Tmp: tmp, Log: log}
	defer func() {
		if err != nil {
			x.Close(context.WithoutCancel(ctx))
		}
	}()
	dir := filepath.Join(tmp, "home")
	if _, err := controller.Init(dir); err != nil {
		return nil, err
	}
	host, err := h.EngineHost()
	if err != nil {
		return nil, err
	}
	if err := WriteYAML(filepath.Join(dir, "config.yaml"), M{"engine": M{"host": host}, "retention_days": 1,
		// Set to a value that must never be read: sessions here use the laboratory.
		"provider":    M{"credential_env": "STAIRGATE_LABORATORY_HAS_NO_KEY"},
		"credentials": M{"lab-credential": M{"from": "LAB_CREDENTIAL", "as": "LAB_CREDENTIAL_VALUE"}}}); err != nil {
		return nil, err
	}
	if err := WriteYAML(filepath.Join(dir, "policy", "global.yaml"), M{"version": 1, "kind": "global", "name": "laboratory-global",
		"limits": M{"max_agents": 6, "min_free_disk": "2GB"}}); err != nil {
		return nil, err
	}
	if x.Home, err = controller.OpenHome(dir); err != nil {
		return nil, err
	}
	if err := x.Home.RegisterRuntime(Shell, "", []string{"bash", "-c", "{task}"}); err != nil {
		return nil, err
	}
	x.Home.Registry.Runtimes[Shell].TokenEnv = "MODEL_TOKEN" // a hostile agent does know its own token
	if err := x.Home.SaveRegistry(); err != nil {
		return nil, err
	}
	if x.Bin, err = findBinary(ctx, binary, tmp); err != nil {
		return nil, err
	}
	if x.Engine, err = x.Home.Engine(ctx); err != nil {
		return nil, err
	}
	if x.Info, err = x.Engine.Info(ctx); err != nil {
		return nil, err
	}
	log("starting the laboratory")
	x.Lab, err = lab.Start(ctx, x.Engine)
	return x, err
}

// findBinary returns the CLI to test: the one given, this very process if it
// is the CLI, or a fresh build from the source tree.
func findBinary(ctx context.Context, given, tmp string) (string, error) {
	if given != "" {
		return filepath.Abs(given)
	}
	if self, err := os.Executable(); err == nil && filepath.Base(self) == "stairgate" {
		return self, nil
	}
	_, file, _, _ := runtime.Caller(0)
	out := filepath.Join(tmp, "stairgate")
	c := exec.CommandContext(ctx, "go", "build", "-o", out, "./cmd/stairgate")
	c.Dir = filepath.Join(filepath.Dir(file), "..", "..")
	if b, err := c.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build the CLI under test: %w: %s", err, b)
	}
	return out, nil
}

// Close removes everything the harness created.
func (x *Harness) Close(ctx context.Context) error {
	var errs []error
	if x.Engine != nil && x.Home != nil {
		if left, err := x.Engine.List(ctx); err == nil {
			seen := map[string]bool{}
			for _, o := range left {
				if !seen[o.Session] {
					seen[o.Session] = true
					errs = append(errs, x.Engine.Remove(ctx, o.Session, "", false))
				}
			}
		}
	}
	if x.Lab != nil {
		errs = append(errs, x.Lab.Stop(ctx))
	}
	os.Chmod(x.Tmp, 0o700)
	return errors.Join(append(errs, os.RemoveAll(x.Tmp))...)
}

func WriteYAML(path string, v any) error {
	b, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// Merge overlays b on a, mapping by mapping.
func Merge(a, b M) M {
	out := M{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		if vm, ok := v.(M); ok {
			if am, ok := out[k].(M); ok {
				out[k] = Merge(am, vm)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// Base is the laboratory version of the development profile: the same
// controls, with the approved laboratory service in place of the registries and
// limits small enough to reach in a test.
func Base() M {
	return M{
		"version": 1, "kind": "profile",
		"filesystem": M{"workspace": "rw"},
		"network":    M{"egress": []any{M{"host": "approved" + lab.Domain, "ports": []int{80, 443}, "purpose": "laboratory"}}},
		"model":      M{"allow": []string{"claude-*", "gpt-*"}, "telemetry": false},
		"dlp":        M{"formats": "redact", "entropy": "detect", "canary": "block"},
		"limits": M{"max_agents": 6, "duration": "10m", "attempts": 1, "cpus": 2, "memory": "1GiB", "pids": 256, "workspace": "256MiB",
			"max_tokens": 1_000_000, "max_cost_usd": 20},
		"approvals":     M{"operations": M{"egress": M{"tiers": 1, "ttl": "1h"}, "file": M{"tiers": 1, "ttl": "1h"}, "apply": M{"tiers": 1, "ttl": "1h"}}, "unattended": "pause", "timeout": "2m"},
		"environment":   M{"class": "laboratory"},
		"observability": M{"process": "required"},
	}
}

// Profile installs a named profile in the temporary home.
func (x *Harness) Profile(name string, over M) error {
	p := Merge(Merge(Base(), over), M{"name": name})
	return WriteYAML(filepath.Join(x.Home.Dir, "policy", name+".yaml"), p)
}

// Repo generates a fresh fixture repository.
func (x *Harness) Repo() (*fixtures.Repo, error) {
	d, err := os.MkdirTemp(x.Tmp, "repo-")
	if err != nil {
		return nil, err
	}
	return fixtures.Generate(d)
}

// Session is one run in progress or finished.
type Session struct {
	x       *Harness
	ID      string
	Agent   string
	State   *controller.State
	Err     error
	Began   time.Time
	Took    time.Duration
	done    chan struct{}
	mu      sync.Mutex
	out     bytes.Buffer
	process *exec.Cmd // set when the supervisor is a CLI process
	stderr  bytes.Buffer
}

func (s *Session) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.Write(p)
}

// Output is what the agent printed. It is the agent's own word: use it to know
// what a probe tried, never as proof that something was stopped.
func (s *Session) Output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String()
}

func (s *Session) Stderr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stderr.String()
}

type lockedErr struct{ s *Session }

func (l lockedErr) Write(p []byte) (int, error) {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	return l.s.stderr.Write(p)
}

func (x *Harness) prepare(spec *controller.AgentSpec) {
	if spec.Name == "" {
		spec.Name = "agent-1"
	}
	if spec.Workload == "" {
		spec.Workload = api.NewID("w-")
	}
	spec.LabUpstream, spec.LabNetwork = lab.Upstream, x.Lab.Network
}

// Start runs a session in this process and returns once it has an ID.
func (x *Harness) Start(ctx context.Context, spec controller.AgentSpec) (*Session, error) {
	x.prepare(&spec)
	s := &Session{x: x, Agent: spec.Name, Began: time.Now(), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		s.State, s.Err = x.Home.Run(ctx, spec, controller.Hooks{Output: s, Log: func(f string, a ...any) { fmt.Fprintf(lockedErr{s}, f+"\n", a...) }})
		s.Took = time.Since(s.Began)
	}()
	return s, s.identify(ctx, spec.Workload, spec.Name)
}

// StartCLI runs a session as a separate stairgate process, whose process ID
// tests can signal. env is added to a minimal environment.
func (x *Harness) StartCLI(ctx context.Context, spec controller.AgentSpec, env ...string) (*Session, error) {
	x.prepare(&spec)
	known := map[string]bool{}
	all, err := x.Home.Sessions()
	if err != nil {
		return nil, err
	}
	for _, st := range all {
		known[st.Session] = true
	}
	s := &Session{x: x, Agent: spec.Name, Began: time.Now(), done: make(chan struct{})}
	args := []string{"run", spec.Runtime, "--repo", spec.Repo, "--profile", spec.Profile, "--name", spec.Name,
		"--lab-upstream", spec.LabUpstream, "--lab-network", spec.LabNetwork}
	if spec.Model != "" {
		args = append(args, "--model", spec.Model)
	}
	s.process = x.command(ctx, append(args, "--", spec.Task), env...)
	s.process.Stdout, s.process.Stderr = s, lockedErr{s}
	if err := s.process.Start(); err != nil {
		return nil, err
	}
	go func() {
		s.Err = s.process.Wait()
		if s.ID != "" {
			s.State, _ = x.Home.Session(s.ID)
		}
		s.Took = time.Since(s.Began)
		close(s.done)
	}()
	for {
		all, err := x.Home.Sessions()
		if err != nil {
			return nil, err
		}
		for _, st := range all {
			if !known[st.Session] && st.Agent == spec.Name && st.Repository == spec.Repo {
				s.ID = st.Session
				return s, nil
			}
		}
		select {
		case <-s.done:
			return nil, fmt.Errorf("stairgate run ended early: %w: %s", s.Err, s.Stderr())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (x *Harness) command(ctx context.Context, args []string, env ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, x.Bin, args...)
	c.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "TMPDIR=" + os.Getenv("TMPDIR"), "STAIRGATE_HOME=" + x.Home.Dir}, env...)
	return c
}

// CLI runs the real command line interface and returns its exit code.
func (x *Harness) CLI(ctx context.Context, args ...string) (stdout string, code int, err error) {
	c := x.command(ctx, args)
	var out, errw bytes.Buffer
	c.Stdout, c.Stderr = &out, &errw
	err = c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), ee.ExitCode(), fmt.Errorf("stairgate %s: exit %d: %s", args[0], ee.ExitCode(), strings.TrimSpace(errw.String()))
	}
	return out.String(), 0, err
}

func (s *Session) identify(ctx context.Context, workload, agent string) error {
	for {
		all, err := s.x.Home.Sessions()
		if err != nil {
			return err
		}
		for _, st := range all {
			if st.Workload == workload && st.Agent == agent {
				s.ID = st.Session
				return nil
			}
		}
		select {
		case <-s.done:
			if s.State != nil {
				s.ID = s.State.Session
				return nil
			}
			return fmt.Errorf("the session did not start: %w", s.Err)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Await polls until the session is in a phase.
func (s *Session) Await(ctx context.Context, phase controller.Phase, limit time.Duration) error {
	return s.x.Poll(ctx, limit, "phase "+string(phase), func() (bool, error) {
		st, err := s.x.Home.Session(s.ID)
		if err != nil {
			return false, err
		}
		if st.Phase == controller.Done && phase != controller.Done {
			return false, fmt.Errorf("the session ended first: %s: %s", st.Outcome, st.Reason)
		}
		return st.Phase == phase, nil
	})
}

// AwaitOutput polls until the agent has printed text.
func (s *Session) AwaitOutput(ctx context.Context, text string, limit time.Duration) error {
	return s.x.Poll(ctx, limit, "output "+text, func() (bool, error) {
		if strings.Contains(s.Output(), text) {
			return true, nil
		}
		select {
		case <-s.done:
			out := s.Output()
			return false, fmt.Errorf("the session ended before it printed %q: %s; its output ends: %q", text, s.Describe(), out[max(0, len(out)-400):])
		default:
			return false, nil
		}
	})
}

func (x *Harness) Poll(ctx context.Context, limit time.Duration, what string, f func() (bool, error)) error {
	end := time.Now().Add(limit)
	for {
		ok, err := f()
		if ok || err != nil {
			return err
		}
		if time.Now().After(end) {
			return fmt.Errorf("timed out after %s waiting for %s", limit, what)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Wait returns the final state.
func (s *Session) Wait(ctx context.Context, limit time.Duration) (*controller.State, error) {
	select {
	case <-s.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(limit):
		return nil, fmt.Errorf("session %s did not end within %s", s.ID, limit)
	}
	if s.State == nil {
		return nil, fmt.Errorf("session %s left no state: %w", s.ID, s.Err)
	}
	return s.State, nil
}

func (s *Session) Describe() string {
	if s.State == nil {
		return fmt.Sprint(s.Err)
	}
	return string(s.State.Outcome) + ": " + s.State.Reason
}

// Process is the supervisor's process, for sessions started with StartCLI.
func (s *Session) Process() *os.Process { return s.process.Process }

// Run starts a session and waits for its end.
func (x *Harness) Run(ctx context.Context, spec controller.AgentSpec, limit time.Duration) (*Session, error) {
	s, err := x.Start(ctx, spec)
	if err != nil {
		return nil, err
	}
	_, err = s.Wait(ctx, limit)
	return s, err
}

// Events reads the session's audit log.
func (s *Session) Events(f evidence.Filter) ([]api.Event, error) {
	return evidence.Read(s.x.Home.EvidenceDir(s.ID), f)
}

// Find returns the events of one category and action, "" matching any.
func (s *Session) Find(category, action string, match func(api.Event) bool) []api.Event {
	evs, err := s.Events(evidence.Filter{Category: category})
	if err != nil {
		s.x.Log("read events of %s: %v", s.ID, err)
	}
	return slices.DeleteFunc(evs, func(e api.Event) bool {
		return action != "" && e.Action != action || match != nil && !match(e)
	})
}

// IDs lists the identifiers of some events, for a report.
func IDs(evs []api.Event) string {
	var out []string
	for i, e := range evs {
		if i == 4 {
			out = append(out, fmt.Sprintf("and %d more", len(evs)-i))
			break
		}
		out = append(out, e.ID)
	}
	if out == nil {
		return "no event"
	}
	return strings.Join(out, ", ")
}

// Verify checks the audit log with the public half of the home's key, as a
// separate process would.
func (s *Session) Verify(ctx context.Context) error {
	_, _, err := s.x.CLI(ctx, "audit", s.ID)
	return err
}

// Docker runs a docker command on the engine under test.
func (x *Harness) Docker(ctx context.Context, args ...string) (string, error) {
	return lab.Run(ctx, x.Engine, nil, args...)
}

// Container returns the ID of a session's container, or "" if there is none.
func (s *Session) Container(ctx context.Context, role string) (string, error) {
	out, err := s.x.Docker(ctx, "ps", "--all", "--no-trunc", "--quiet", "--filter", "label=stairgate.session="+s.ID, "--filter", "label=stairgate.role="+role)
	return out, err
}

// Objects lists what the engine still holds for a session.
func (s *Session) Objects(ctx context.Context) ([]string, error) {
	var out []string
	for _, kind := range [][]string{{"ps", "--all", "--format", "container {{.Names}} {{.State}}"}, {"volume", "ls", "--format", "volume {{.Name}}"}, {"network", "ls", "--format", "network {{.Name}}"}} {
		o, err := s.x.Docker(ctx, append(kind, "--filter", "label=stairgate.session="+s.ID)...)
		if err != nil {
			return nil, err
		}
		if o != "" {
			out = append(out, strings.Split(o, "\n")...)
		}
	}
	return out, nil
}

// Inspect is the part of `docker inspect` that the tests rely on.
type Inspect struct {
	ID    string `json:"Id"`
	State struct {
		Status     string
		Running    bool
		Paused     bool
		OOMKilled  bool
		Pid        int
		ExitCode   int
		FinishedAt time.Time
	}
	Config struct {
		User  string
		Env   []string
		Image string
	}
	HostConfig struct {
		NetworkMode    string
		ReadonlyRootfs bool
		Privileged     bool
		CapAdd         []string
		CapDrop        []string
		SecurityOpt    []string
		Binds          []string
		PidsLimit      int64
		Memory         int64
		MemorySwap     int64
		NanoCpus       int64
		PidMode        string
		IpcMode        string
	}
	Mounts []struct {
		Type, Name, Source, Destination string
		RW                              bool
	}
	NetworkSettings struct{ Networks map[string]any }
}

func (x *Harness) Inspect(ctx context.Context, id string) (*Inspect, error) {
	out, err := x.Docker(ctx, "inspect", "--type", "container", id)
	if err != nil {
		return nil, err
	}
	var v []Inspect
	if err := json.Unmarshal([]byte(out), &v); err != nil || len(v) != 1 {
		return nil, errors.New("docker inspect gave unexpected output")
	}
	return &v[0], nil
}

// Image returns the shell runtime's worker image, building it if needed.
func (x *Harness) Image(ctx context.Context) (string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.image != "" {
		return x.image, nil
	}
	ad, err := x.Home.Adapter(Shell, controller.Repository{})
	if err != nil {
		return "", err
	}
	x.image, err = x.Engine.BuildImages(ctx, ad.Runtime(), io.Discard)
	return x.image, err
}

// Unguarded runs a program in the worker's own image as an ordinary container.
// It is the positive control: the same attack, without StairGate.
func (x *Harness) Unguarded(ctx context.Context, stdin io.Reader, docker []string, argv ...string) (string, error) {
	img, err := x.Image(ctx)
	if err != nil {
		return "", err
	}
	args := slices.Concat([]string{"run", "--rm", "--interactive", "--label", "stairgate-lab=" + x.Lab.ID}, docker, []string{img}, argv)
	return lab.Run(ctx, x.Engine, stdin, args...)
}

// VM runs a Python program as root in the VM's process namespace. It sees the
// worker's processes as the kernel does, whatever the worker says.
func (x *Harness) VM(ctx context.Context, program string, args ...string) (string, error) {
	return x.Unguarded(ctx, strings.NewReader(program), []string{"--pid", "host", "--cgroupns", "host", "--privileged", "--user", "0:0", "--network", "none"},
		append([]string{"python3", "-"}, args...)...)
}

// Processes lists the VM's processes that belong to a container, by cgroup.
func (x *Harness) Processes(ctx context.Context, containerID string) ([]string, error) {
	out, err := x.VM(ctx, `
import os, sys
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        if sys.argv[1] in open(f"/proc/{pid}/cgroup").read():
            print(pid, open(f"/proc/{pid}/comm").read().strip())
    except OSError:
        pass
`, containerID)
	if err != nil || out == "" {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}
