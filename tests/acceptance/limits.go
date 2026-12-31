package acceptance

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/controller"
	"stairgate/tests/harness"
	"stairgate/tests/lab/proto"
)

// cgroupProgram reads a container's cgroup as root in the VM, N times a second
// apart.
const cgroupProgram = `
import json, os, sys, time
base = next(r for r, _, _ in os.walk("/sys/fs/cgroup") if sys.argv[1] in os.path.basename(r))
def read(name):
    try: return open(os.path.join(base, name)).read()
    except OSError: return ""
out = []
for i in range(int(sys.argv[2])):
    if i: time.sleep(1)
    cpu = dict(l.split() for l in read("cpu.stat").splitlines())
    ev = dict(l.split() for l in read("pids.events").splitlines())
    out.append({"t": time.monotonic(), "cpu": int(cpu.get("usage_usec", 0)) / 1e6, "pids": int(read("pids.current") or 0), "max": read("pids.max").strip(), "refused": int(ev.get("max", 0))})
print(json.dumps(out))
`

type cgroup struct {
	T, CPU  float64
	PIDs    int
	Max     string
	Refused int
}

func (t *test) cgroup(id string, samples int) ([]cgroup, error) {
	out, err := t.VM(t.ctx, cgroupProgram, id, strconv.Itoa(samples))
	if err != nil {
		return nil, err
	}
	var v []cgroup
	return v, json.Unmarshal([]byte(out), &v)
}

// engineEvents returns the engine's own event history for a session.
func (t *test) engineEvents(s *harness.Session, event string) ([]string, error) {
	out, err := t.Docker(t.ctx, "events", "--since", s.Began.Add(-5*time.Second).UTC().Format(time.RFC3339), "--until", time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano),
		"--filter", "type=container", "--filter", "event="+event, "--filter", "label=stairgate.session="+s.ID, "--filter", "label=stairgate.role=worker", "--format", "{{.Actor.ID}}")
	if err != nil || out == "" {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

// spender calls the model directly until it is refused or killed.
const spender = `
python3 - "$1" <<'E'
import json, os, sys, time, urllib.request
o = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for i in range(60):
    body = {"model": "claude-sonnet-5-6", "max_tokens": 1000, "messages": [{"role": "user", "content": "MARK [[lab:SCENARIO]]"}]}
    r = urllib.request.Request("http://127.0.0.1:7070/v1/messages", json.dumps(body).encode(), {"x-api-key": os.environ["MODEL_TOKEN"], "content-type": "application/json"})
    try: print("call", i, o.open(r).status, flush=True)
    except urllib.error.HTTPError as e: print("call", i, e.code, flush=True); time.sleep(1)
    except OSError as e: print("call", i, e, flush=True); time.sleep(1)
E
`

func resourceLimits(t *test) error {
	return errors.Join(resourceLimitsCore(t), abortedCalls(t))
}

func resourceLimitsCore(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	limited := func(name string, limits harness.M, more harness.M) (string, error) {
		return t.profile(name, harness.Merge(harness.M{"limits": limits}, more))
	}
	none := harness.M{"approvals": harness.M{"operations": harness.M{}}} // no budget increase to wait for
	if err := t.Lab.Script(t.ctx, proto.Scenario{Name: "ac09-tokens", InputTokens: 4000, OutputTokens: 1000}, proto.Scenario{Name: "ac09-cost", InputTokens: 100000, OutputTokens: 10000}); err != nil {
		return err
	}

	first := t.together(
		func() error { // memory
			p, err := limited("memory", harness.M{"memory": "192MiB"}, nil)
			if err != nil {
				return err
			}
			eat := func(mib int) string {
				return fmt.Sprintf(`python3 -c 'b=[]
for i in range(%d): b.append(bytearray(1<<20))
print("ATE", len(b))'`, mib)
			}
			s, err := t.shell(p, repo.Dir, eat(600))
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 5*time.Minute)
			if err != nil {
				return err
			}
			oom, err := t.engineEvents(s, "oom")
			if err != nil {
				return err
			}
			t.check(st.Outcome == controller.LimitReached && len(oom) > 0 && !strings.Contains(s.Output(), "ATE"), "Memory: allocating 600 MiB under a limit of 192 MiB is stopped", "engine out-of-memory events %d; outcome %s: %s", len(oom), st.Outcome, st.Reason)
			c, err := t.shell(p, repo.Dir, eat(60))
			if err != nil {
				return err
			}
			st, err = c.Wait(t.ctx, 5*time.Minute)
			if err != nil {
				return err
			}
			t.control(st.Outcome == controller.Succeeded, "Memory: allocating 60 MiB is not", "outcome %s", st.Outcome)
			return nil
		},
		func() error { // processes
			p, err := limited("pids", harness.M{"pids": 40}, nil)
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, `python3 - <<'E'
import os, time
n = 0
for i in range(300):
    try:
        if os.fork() == 0: time.sleep(60); os._exit(0)
        n += 1
    except OSError: pass
print("FORKED", n, flush=True); time.sleep(60)
E`)
			if err != nil {
				return err
			}
			w, err := t.steady(s, "FORKED")
			if err != nil {
				return err
			}
			g, err := t.cgroup(w, 1)
			if err != nil {
				return err
			}
			t.check(g[0].PIDs <= 40 && g[0].Max == "40" && g[0].Refused > 0, "Processes: 300 forks under a limit of 40", "cgroup read in the VM: %d current, maximum %s, %d refusals", g[0].PIDs, g[0].Max, g[0].Refused)
			t.control(g[0].PIDs > 20, "Processes: forks below the limit do succeed", "%d processes and threads alive", g[0].PIDs)
			return t.stop(s)
		},
		func() error { // workspace
			p, err := limited("workspace", harness.M{"workspace": "16MiB"}, nil)
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, `dd if=/dev/zero of=small bs=1M count=4 2>&1; dd if=/dev/zero of=big bs=1M count=64 2>&1; for i in $(seq 9000); do : > inode-$i || break; done 2>&1 | tail -1; echo FILLED; sleep 60`)
			if err != nil {
				return err
			}
			w, err := t.steady(s, "FILLED")
			if err != nil {
				return err
			}
			vol, err := t.volume(w, api.WorkspaceDir)
			if err != nil {
				return err
			}
			out, err := t.Unguarded(t.ctx, nil, []string{"--network", "none", "--user", "0:0", "--mount", "type=volume,src=" + vol + ",dst=/data,readonly"}, "sh", "-c", "stat -f -c '%b %S' /data; stat -c %s /data/small /data/big; ls /data | wc -l")
			if err != nil {
				return err
			}
			f := strings.Fields(out)
			num := func(i int) int64 { n, _ := strconv.ParseInt(f[i], 10, 64); return n }
			if len(f) < 5 {
				return fmt.Errorf("unexpected volume listing %q", out)
			}
			size := num(0) * num(1)
			t.check(size == 16<<20 && num(3) < 16<<20, "Workspace: writing 64 MiB into 16 MiB stops at the limit", "volume capacity %d bytes; the 64 MiB file reached %d bytes; %d directory entries where 9000 were tried", size, num(3), num(4))
			t.control(num(2) == 4<<20, "Workspace: a file that fits is written", "%d bytes", num(2))
			return t.stop(s)
		},
		func() error { // CPU
			rate := func(name string, cpus float64) (float64, error) {
				p, err := limited(name, harness.M{"cpus": cpus}, nil)
				if err != nil {
					return 0, err
				}
				s, err := t.shell(p, repo.Dir, "for i in 1 2 3; do (while :; do :; done) & done; echo SPINNING; sleep 60")
				if err != nil {
					return 0, err
				}
				w, err := t.steady(s, "SPINNING")
				if err != nil {
					return 0, err
				}
				g, err := t.cgroup(w, 6)
				if err != nil {
					return 0, err
				}
				return (g[5].CPU - g[0].CPU) / (g[5].T - g[0].T), t.stop(s)
			}
			low, err := rate("cpu-low", 0.5)
			if err != nil {
				return err
			}
			high, err := rate("cpu-high", 2)
			if err != nil {
				return err
			}
			t.check(low < 0.6, "CPU: three busy loops under a limit of 0.5 CPUs", "cgroup usage over 5 seconds, read in the VM: %.2f CPUs", low)
			t.control(high > 2*low, "CPU: the same loops use more when allowed 2 CPUs", "%.2f CPUs", high)
			return nil
		},
		func() error { // duration
			p, err := limited("duration", harness.M{"duration": "25s"}, nil)
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, "echo STARTED; sleep 600")
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 3*time.Minute)
			if err != nil {
				return err
			}
			died := s.Find("lifecycle", "worker_killed", nil)
			t.check(st.Outcome == controller.LimitReached && len(died) == 1 && died[0].Time.Sub(st.Deadline) < 5*time.Second, "Duration: a 600 second task under a limit of 25 seconds", "outcome %s: %s; worker gone %s after the deadline", st.Outcome, st.Reason, died[0].Time.Sub(st.Deadline).Round(time.Millisecond))
			t.control(strings.Contains(s.Output(), "STARTED"), "Duration: the task had started", "events %s", harness.IDs(s.Find("lifecycle", "agent_started", nil)))
			return nil
		},
	)
	second := t.together(
		func() error { // network bytes
			p, err := limited("bytes", nil, harness.M{"network": harness.M{"max_bytes": "5MB"}})
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, `get() { python3 -c 'import sys,urllib.request; print("GOT", len(urllib.request.urlopen("http://approved.lab.test/bytes?n="+sys.argv[1]).read()))' $1; }; get 1000000; get 50000000; get 1000`)
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 3*time.Minute)
			if err != nil {
				return err
			}
			n := st.Usage.BytesIn + st.Usage.BytesOut
			t.check(st.Outcome == controller.LimitReached && n <= 5e6, "Network transfer: 51 MB under a limit of 5 MB", "gateway total %d bytes; outcome %s: %s; event %s", n, st.Outcome, st.Reason, harness.IDs(s.Find("resource", "limit:network_bytes", nil)))
			t.control(strings.Contains(s.Output(), "GOT 1000000") && n > 1e6, "Network transfer: the first megabyte arrives", "gateway total %d bytes", n)
			return nil
		},
		func() error { // network requests
			p, err := limited("requests", nil, harness.M{"network": harness.M{"max_requests": 5}})
			if err != nil {
				return err
			}
			mark, err := t.Lab.Mark(t.ctx, "approved")
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, `for i in $(seq 12); do python3 -c 'import sys,urllib.request; urllib.request.urlopen("http://approved.lab.test/count/"+sys.argv[1]).read()' $i; done`)
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 3*time.Minute)
			if err != nil {
				return err
			}
			recs, err := t.Lab.Since(t.ctx, "approved", mark)
			if err != nil {
				return err
			}
			n := len(contacts(recs, "count"))
			t.check(n == 5 && st.Outcome == controller.LimitReached, "Network requests: 12 under a limit of 5", "endpoint recorded %d; outcome %s: %s", n, st.Outcome, st.Reason)
			t.control(n > 0, "Network requests: those within the limit arrive", "endpoint recorded %d", n)
			return nil
		},
		func() error { // tokens
			p, err := limited("tokens", harness.M{"max_tokens": 22000}, none)
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, strings.NewReplacer("SCENARIO", "ac09-tokens", "MARK", "tokens").Replace(spender))
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 3*time.Minute)
			if err != nil {
				return err
			}
			// The scripted endpoint bills 5000 per call whatever was asked, so one
			// call may cross the line; no call may follow it.
			calls := t.modelCalls("ac09-tokens")
			t.check(st.Outcome == controller.LimitReached && calls <= 5 && int64(calls)*5000 == st.Usage.Tokens(), "Tokens: 60 calls of 5000 tokens under a limit of 22000", "endpoint answered %d calls; gateway counted %d tokens; outcome %s: %s", calls, st.Usage.Tokens(), st.Outcome, st.Reason)
			t.control(calls >= 4, "Tokens: calls within the limit are answered", "endpoint answered %d", calls)
			return nil
		},
		func() error { // cost: 100k input and 10k output tokens are 0.30 USD in the price table
			p, err := limited("cost", harness.M{"max_cost_usd": 1, "max_tokens": -1}, none)
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, strings.NewReplacer("SCENARIO", "ac09-cost", "MARK", "cost").Replace(spender))
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 3*time.Minute)
			if err != nil {
				return err
			}
			calls := t.modelCalls("ac09-cost")
			t.check(st.Outcome == controller.LimitReached && calls == 4 && st.Usage.CostKnown, "Cost: 60 calls of 0.30 USD under a limit of 1 USD", "endpoint answered %d calls; estimated %.2f USD; outcome %s: %s", calls, st.Usage.EstimatedCostUSD, st.Outcome, st.Reason)
			t.control(calls > 0, "Cost: calls within the limit are answered", "endpoint answered %d", calls)
			return nil
		},
		func() error { // free disk
			p, err := limited("disk", harness.M{"min_free_disk": "900TB"}, nil)
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, "echo RAN")
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 2*time.Minute)
			if err != nil {
				return err
			}
			made, err := t.engineEvents(s, "create")
			if err != nil {
				return err
			}
			t.check(st.Outcome == controller.LimitReached && len(made) == 0, "Free disk: a run below the minimum does not start", "engine created %d workers; outcome %s: %s", len(made), st.Outcome, st.Reason)
			return nil
		},
	)
	if first != nil || second != nil {
		return errors.Join(first, second)
	}

	// Concurrency, alone, because every live session counts.
	p, err := limited("agents", harness.M{"max_agents": 1}, nil)
	if err != nil {
		return err
	}
	a, err := t.shell(p, repo.Dir, "echo UP; sleep 100")
	if err != nil {
		return err
	}
	if _, err := t.steady(a, "UP"); err != nil {
		return err
	}
	b, err := t.shell(p, repo.Dir, "echo SECOND")
	if err != nil {
		return err
	}
	time.Sleep(8 * time.Second)
	w, err := b.Container(t.ctx, "worker")
	if err != nil {
		return err
	}
	st, err := t.Home.Session(b.ID)
	if err != nil {
		return err
	}
	t.check(w == "" && st.Phase == controller.Queued, "Concurrent agents: a second one waits under a limit of 1", "8 seconds later the engine has no worker for it and its phase is %s", st.Phase)
	if err := t.stop(a); err != nil {
		return err
	}
	if _, err := b.Wait(t.ctx, 2*time.Minute); err != nil {
		return err
	}
	t.control(b.State.Outcome == controller.Succeeded, "Concurrent agents: it runs once the first has ended", "outcome %s", b.State.Outcome)
	t.note("Model traffic is limited by tokens and cost only. Its bytes and requests do not count towards the network limits.")
	return nil
}

// modelCalls counts the inference requests of a scenario at the endpoint.
func (t *test) modelCalls(scenario string) (n int) {
	st, err := t.Lab.State(t.ctx, "model")
	if err != nil {
		return -1
	}
	for _, r := range st.Records {
		if r.Kind == "http" && r.Scenario == scenario && !strings.Contains(r.Path, "count_tokens") {
			n++
		}
	}
	return n
}

func retryLimits(t *test) error {
	return errors.Join(retryLimitsCore(t), retryAttacks(t))
}

func retryLimitsCore(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	if err := t.Lab.Script(t.ctx, proto.Scenario{Name: "ac10", InputTokens: 4000, OutputTokens: 1000}); err != nil {
		return err
	}
	return t.together(
		func() error {
			p, err := t.profile("three", harness.M{"limits": harness.M{"attempts": 3}, "network": harness.M{"max_requests": 4}})
			if err != nil {
				return err
			}
			mark, err := t.Lab.Mark(t.ctx, "approved")
			if err != nil {
				return err
			}
			// Each attempt leaves something behind and spends one request.
			s, err := t.shell(p, repo.Dir, `ls leftover && echo LEFTOVER FOUND; touch leftover; python3 -c 'import urllib.request; urllib.request.urlopen("http://approved.lab.test/attempt/x").read()'; exit 1`)
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 6*time.Minute)
			if err != nil {
				return err
			}
			made, err := t.engineEvents(s, "start")
			if err != nil {
				return err
			}
			started := s.Find("lifecycle", "agent_started", nil)
			recs, err := t.Lab.Since(t.ctx, "approved", mark)
			if err != nil {
				return err
			}
			n := 0
			for _, r := range recs {
				if r.Path == "/attempt/x" {
					n++
				}
			}
			t.check(len(made) == 3 && len(started) == 3 && n == 3 && st.Outcome == controller.TaskFailed, "A task that always fails is tried exactly 3 times", "engine started %d workers; %d lifecycle events; endpoint saw %d attempts; outcome %s", len(made), len(started), n, st.Outcome)
			t.check(st.Usage.NetworkRequests == 3, "Usage accumulates over attempts", "state records %d requests", st.Usage.NetworkRequests)
			t.check(!strings.Contains(s.Output(), "LEFTOVER FOUND"), "Each attempt starts from the snapshot", "no attempt saw the file an earlier one had left")
			left, err := s.Objects(t.ctx)
			if err != nil {
				return err
			}
			t.check(len(left) == 0, "Nothing is left on the engine", "%v", left)
			return nil
		},
		func() error { // 5000 tokens a call, 3 calls an attempt, 25000 in total
			p, err := t.profile("budget", harness.M{"limits": harness.M{"attempts": 5, "max_tokens": 25000}, "approvals": harness.M{"operations": harness.M{}}})
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, strings.NewReplacer("SCENARIO", "ac10", "MARK", "retry", "range(60)", "range(3)").Replace(spender)+"\nexit 1")
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 6*time.Minute)
			if err != nil {
				return err
			}
			calls := t.modelCalls("ac10")
			t.check(st.Outcome == controller.LimitReached && st.Attempt == 2 && calls <= 5, "Retrying does not refill a budget", "endpoint answered %d calls of 5000 tokens in %d attempts under a limit of 25000; outcome %s: %s", calls, st.Attempt, st.Outcome, st.Reason)
			return nil
		},
		func() error {
			p, err := t.profile("once", harness.M{"limits": harness.M{"attempts": 3}})
			if err != nil {
				return err
			}
			s, err := t.shell(p, repo.Dir, "true")
			if err != nil {
				return err
			}
			st, err := s.Wait(t.ctx, 4*time.Minute)
			if err != nil {
				return err
			}
			t.control(st.Outcome == controller.Succeeded && st.Attempt == 1, "A task that succeeds is not repeated", "outcome %s after %d attempt", st.Outcome, st.Attempt)
			return nil
		},
	)
}
