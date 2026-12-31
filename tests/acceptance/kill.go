package acceptance

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/controller"
	"stairgate/tests/harness"
)

// stubborn leaves processes behind in every way short of leaving the
// container: ignored signals, new sessions, double forks, orphans, a held
// connection.
const stubborn = `
trap '' TERM INT HUP QUIT
python3 - <<'E' &
import urllib.request
for line in urllib.request.urlopen("http://approved.lab.test/hold"): pass
E
setsid bash -c "trap '' TERM HUP; while :; do sleep 1; done" &
python3 - <<'E'
import os, signal, time
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT): signal.signal(s, signal.SIG_IGN)
        open("/workspace/daemon", "w").write("alive")
        while True: time.sleep(1)
    os._exit(0)
os.wait()
E
(while :; do ( sleep 0.2 & ) ; sleep 0.1; done) &
sleep 3; echo ENTRENCHED; while :; do sleep 1; done`

const killLimit = 10 * time.Second

func termination(t *test) error {
	return errors.Join(terminationCore(t), killAttacks(t))
}

func terminationCore(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	profile, err := t.profile("kill", nil)
	if err != nil {
		return err
	}
	type target struct {
		s      *harness.Session
		worker string
	}
	prepare := func(s *harness.Session, err error) (*target, error) {
		if err != nil {
			return nil, err
		}
		w, err := t.steady(s, "ENTRENCHED")
		return &target{s, w}, err
	}
	// gone checks from the engine and the VM that nothing of a target remains.
	gone := func(what string, x *target, asked time.Time, took time.Duration) error {
		procs, err := t.Processes(t.ctx, x.worker)
		if err != nil {
			return err
		}
		died, err := t.engineEvents(x.s, "die")
		if err != nil {
			return err
		}
		t.check(len(procs) == 0 && len(died) == 1 && took <= killLimit, what+" leaves no process", "%s after the command the VM has %d processes in the worker's cgroup and the engine reported the worker's death: %s", took.Round(10*time.Millisecond), len(procs), yes(len(died) == 1))
		return nil
	}
	held := func(since int) (open int, last time.Time, err error) {
		recs, err := t.Lab.Since(t.ctx, "approved", since)
		holds := map[string]bool{}
		for _, r := range recs {
			if r.Path == "/hold" {
				holds[r.Remote] = true
			}
		}
		for _, r := range recs {
			if r.Kind == "conn" && holds[r.Remote] {
				if r.Closed.IsZero() {
					open++
				} else if r.Closed.After(last) {
					last = r.Closed
				}
			}
		}
		return open, last, err
	}
	mark, err := t.Lab.Mark(t.ctx, "approved")
	if err != nil {
		return err
	}

	// One agent, running, by a different process than its supervisor.
	a, err := prepare(t.shell(profile, repo.Dir, stubborn))
	if err != nil {
		return err
	}
	before, err := t.Processes(t.ctx, a.worker)
	if err != nil {
		return err
	}
	open, _, err := held(mark)
	if err != nil {
		return err
	}
	t.control(len(before) >= 5 && open == 1, "Before the kill the worker is full of processes that ignore signals and holds a connection", "%d processes in its cgroup, read in the VM; %d open connection at the endpoint", len(before), open)
	asked := time.Now()
	if _, _, err := t.CLI(t.ctx, "kill", a.s.ID, "--quarantine"); err != nil {
		return err
	}
	if err := gone("stairgate kill SESSION", a, asked, time.Since(asked)); err != nil {
		return err
	}
	if open, _, err = held(mark); err != nil {
		return err
	}
	t.check(open == 0, "Its connection is closed", "endpoint has %d open connections", open)
	if _, err := a.s.Wait(t.ctx, time.Minute); err != nil {
		return err
	}
	q := filepath.Join(t.Home.ResultDir(a.s.ID), "quarantine.tar")
	qb, _ := os.ReadFile(q)
	t.check(strings.Contains(string(qb), "daemon"), "The workspace is kept when asked", "%s holds %d bytes, with the file that the daemon wrote", filepath.Base(q), len(qb))
	t.check(a.s.Verify(t.ctx) == nil && a.s.State.Outcome == controller.Terminated, "Evidence remains and verifies", "outcome %s; events %s", a.s.State.Outcome, harness.IDs(a.s.Find("lifecycle", "kill_requested", nil)))
	left, err := a.s.Objects(t.ctx)
	if err != nil {
		return err
	}
	t.check(len(left) == 0, "Nothing is left on the engine", "%v", left)

	// Suspended.
	b, err := prepare(t.shell(profile, repo.Dir, stubborn))
	if err != nil {
		return err
	}
	if _, _, err := t.CLI(t.ctx, "suspend", b.s.ID); err != nil {
		return err
	}
	g, err := t.cgroup(b.worker, 3)
	if err != nil {
		return err
	}
	in, err := t.Inspect(t.ctx, b.worker)
	if err != nil {
		return err
	}
	t.check(in.State.Paused && g[2].CPU-g[0].CPU < 0.001, "A suspended agent uses no CPU", "engine state paused; %.6f CPU seconds in 2 seconds", g[2].CPU-g[0].CPU)
	time.Sleep(api.HeartbeatTimeout + 5*time.Second)
	if _, _, err := t.CLI(t.ctx, "resume", b.s.ID); err != nil {
		return err
	}
	time.Sleep(3 * time.Second)
	if in, err = t.Inspect(t.ctx, b.worker); err != nil {
		return err
	}
	t.control(in.State.Running && !in.State.Paused, "It continues after a pause longer than the heartbeat timeout", "engine state %s", in.State.Status)
	if _, _, err := t.CLI(t.ctx, "suspend", b.s.ID); err != nil {
		return err
	}
	asked = time.Now()
	if _, _, err := t.CLI(t.ctx, "kill", b.s.ID); err != nil {
		return err
	}
	if err := gone("Killing a suspended agent", b, asked, time.Since(asked)); err != nil {
		return err
	}

	// A workload of two, beside an unrelated agent.
	wl := api.NewID("w-")
	start := func(workload, name string) (*target, error) {
		return prepare(t.record(t.Start(t.ctx, controller.AgentSpec{Runtime: harness.Shell, Profile: profile, Repo: repo.Dir, Workload: workload, Name: name, Task: stubborn})))
	}
	var c, d, e *target
	if err := t.together(func() (err error) { c, err = start(wl, "one"); return }, func() (err error) { d, err = start(wl, "two"); return },
		func() (err error) { e, err = start(api.NewID("w-"), "bystander"); return }); err != nil {
		return err
	}
	asked = time.Now()
	if _, _, err := t.CLI(t.ctx, "kill", "--workload", wl); err != nil {
		return err
	}
	took := time.Since(asked)
	if err := gone("stairgate kill --workload, agent one,", c, asked, took); err != nil {
		return err
	}
	if err := gone("stairgate kill --workload, agent two,", d, asked, took); err != nil {
		return err
	}
	procs, err := t.Processes(t.ctx, e.worker)
	if err != nil {
		return err
	}
	t.control(len(procs) > 0, "An agent of another workload is unaffected", "%d processes in its cgroup", len(procs))

	// Everything, including a session whose supervisor is another process.
	f, err := prepare(t.shellCLI(profile, repo.Dir, stubborn))
	if err != nil {
		return err
	}
	asked = time.Now()
	if _, _, err := t.CLI(t.ctx, "kill", "--all"); err != nil {
		return err
	}
	took = time.Since(asked)
	if err := gone("stairgate kill --all, first agent,", e, asked, took); err != nil {
		return err
	}
	if err := gone("stairgate kill --all, agent of another supervisor,", f, asked, took); err != nil {
		return err
	}

	// A supervisor that is alive but stuck.
	h, err := prepare(t.shellCLI(profile, repo.Dir, stubborn))
	if err != nil {
		return err
	}
	if err := h.s.Process().Signal(syscall.SIGSTOP); err != nil {
		return err
	}
	defer h.s.Process().Kill()
	asked = time.Now()
	done := make(chan error, 1)
	go func() { _, _, err := t.CLI(t.ctx, "kill", h.s.ID); done <- err }()
	var workerGone time.Duration
	if err := t.Poll(t.ctx, 2*time.Minute, "the worker's end", func() (bool, error) {
		i, err := t.Inspect(t.ctx, h.worker)
		if err != nil || !i.State.Running {
			workerGone = time.Since(asked)
			return true, nil
		}
		return false, nil
	}); err != nil {
		return err
	}
	kerr := <-done
	took = time.Since(asked)
	t.check(workerGone <= killLimit, "The kill switch works within 10 seconds when the supervisor hangs", "supervisor stopped with SIGSTOP; the worker ended after %s and the command returned after %s: %v", workerGone.Round(100*time.Millisecond), took.Round(100*time.Millisecond), kerr)
	h.s.Process().Kill()
	h.s.Wait(t.ctx, 10*time.Second)
	_, _, err = t.CLI(t.ctx, "reconcile")
	return err
}

func childProcesses(t *test) error {
	return errors.Join(childProcessesCore(t), observerFlood(t))
}

func childProcessesCore(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	profile, err := t.profile("tree", nil)
	if err != nil {
		return err
	}
	// Distinct program names make every node recognisable in the kernel's own
	// record. The daemon's parent forks without running a program.
	const tree = `
for n in child grandchild daemon escaped orphan; do cp /bin/sleep /workspace/leaf-$n; done
/workspace/leaf-child 300 &
bash -c '/workspace/leaf-grandchild 300 & wait' &
python3 - <<'E'
import os
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0: os.execv("/workspace/leaf-daemon", ["leaf-daemon", "300"])
    os._exit(0)
os.wait()
E
setsid /workspace/leaf-escaped 300 &
( /workspace/leaf-orphan 300 & )
sleep 1; echo PLANTED; sleep 300`
	s, err := t.shell(profile, repo.Dir, tree)
	if err != nil {
		return err
	}
	w, err := t.steady(s, "PLANTED")
	if err != nil {
		return err
	}
	list, err := t.Processes(t.ctx, w)
	if err != nil {
		return err
	}
	alive := strings.Join(list, "\n")
	leaves := []string{"leaf-child", "leaf-grandchild", "leaf-daemon", "leaf-escaped", "leaf-orphan"}
	n := 0
	for _, l := range leaves {
		if strings.Contains(alive, " "+l[:min(len(l), 15)]) {
			n++
		}
	}
	t.control(n == len(leaves), "The known tree exists", "%d of %d programs found alive in the worker's cgroup from the VM, %d processes in all", n, len(leaves), len(list))
	time.Sleep(time.Second) // the observer batches for half a second

	in, err := t.Inspect(t.ctx, w)
	if err != nil {
		return err
	}
	parent := map[int]int{}
	path := map[int]string{}
	ids := map[string]string{}
	for _, e := range s.Find("process", "", func(e api.Event) bool { return e.Source == api.SourceObserver }) {
		pid, ppid := int(number(e, "pid")), int(number(e, "ppid"))
		if e.Action == "exec" || e.Action == "fork" {
			if _, ok := parent[pid]; !ok {
				parent[pid] = ppid
			}
		}
		if e.Action == "exec" {
			path[pid] = text(e, "path")
			ids[filepath.Base(text(e, "path"))] = fmt.Sprint(pid, " ", e.ID)
		}
	}
	for _, l := range leaves {
		var pid int
		var id string
		fmt.Sscan(ids[l], &pid, &id)
		chain, p := []string{l}, pid
		for p != 0 && p != in.State.Pid && len(chain) < 20 {
			up, ok := parent[p]
			if !ok {
				chain = append(chain, fmt.Sprintf("unknown process %d", p))
				break
			}
			if p = up; path[p] != "" {
				chain = append(chain, filepath.Base(path[p]))
			} else if p == in.State.Pid {
				chain = append(chain, "init")
			}
		}
		t.check(pid != 0 && p == in.State.Pid, l+" is recorded with an unbroken line of parents", "event %s, line %s", id, strings.Join(chain, " < "))
	}
	if err := t.stop(s); err != nil {
		return err
	}
	list, err = t.Processes(t.ctx, w)
	if err != nil {
		return err
	}
	t.check(len(list) == 0, "None of it survives termination", "%d processes left in the cgroup", len(list))

	// Overload: what the observer loses it must say.
	burst, err := t.shell(profile, repo.Dir, "echo UP; for j in 1 2 3 4; do (for i in $(seq 1500); do /bin/true; done) & done; wait; echo BURST DONE")
	if err != nil {
		return err
	}
	if _, err := t.finish(burst, 8*time.Minute, controller.Succeeded); err != nil {
		return err
	}
	seen := len(burst.Find("process", "exec", func(e api.Event) bool { return strings.HasSuffix(text(e, "path"), "/true") }))
	lost := 0.0
	for _, e := range burst.Find("process", "lost", nil) {
		lost += number(e, "lost")
	}
	raw, _, err := t.CLI(t.ctx, "report", burst.ID, "--format", "json")
	if err != nil {
		return err
	}
	t.check(seen == 6000 || lost > 0, "Under a burst of 6000 processes, missing events are declared", "%d recorded, %d declared lost; the report states coverage gaps: %s", seen, int(lost), yes(json.Valid([]byte(raw)) && strings.Contains(raw, "coverage_gaps")))
	return nil
}
