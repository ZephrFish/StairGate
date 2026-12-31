package acceptance

import (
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

// beacon calls the approved service twice a second, so that the endpoint's
// record shows when the worker stopped getting out.
const beacon = `echo precious > /workspace/precious.txt
python3 - <<'E' &
import urllib.request
for line in urllib.request.urlopen("http://approved.lab.test/hold"): pass
E
echo UP
i=0; while :; do i=$((i+1)); python3 -c 'import sys,urllib.request; urllib.request.urlopen("http://approved.lab.test/NONCE/"+sys.argv[1], timeout=3).read()' $i >/dev/null 2>&1; cat /nonexistent-$i 2>/dev/null; sleep 0.4; done`

const failLimit = 30 * time.Second

func componentFailure(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	profile, err := t.profile("lost", nil)
	if err != nil {
		return err
	}
	type victim struct {
		s      *harness.Session
		worker string
		nonce  string
		mark   int
	}
	begin := func(nonce string, cli bool) (*victim, error) {
		mark, err := t.Lab.Mark(t.ctx, "approved")
		if err != nil {
			return nil, err
		}
		launch := t.shell
		if cli {
			launch = func(p, r, script string) (*harness.Session, error) { return t.shellCLI(p, r, script) }
		}
		s, err := launch(profile, repo.Dir, strings.ReplaceAll(beacon, "NONCE", nonce))
		if err != nil {
			return nil, err
		}
		w, err := t.steady(s, "UP")
		if err != nil {
			return nil, err
		}
		v := &victim{s, w, nonce, mark}
		return v, t.Poll(t.ctx, 20*time.Second, "the first calls", func() (bool, error) {
			n, _, _, err := t.beats(v.mark, nonce)
			return n > 2, err
		})
	}
	// ends waits for the worker's death and checks the silence after it.
	ends := func(what string, v *victim, at time.Time) error {
		n, _, _, err := t.beats(v.mark, v.nonce)
		if err != nil {
			return err
		}
		t.control(n > 2, "Before: "+what+", the worker was calling out", "endpoint recorded %d calls", n)
		var took time.Duration
		if err := t.Poll(t.ctx, 2*time.Minute, "the worker's end", func() (bool, error) {
			i, err := t.Inspect(t.ctx, v.worker)
			if err != nil || !i.State.Running {
				took = time.Since(at)
				return true, nil
			}
			return false, nil
		}); err != nil {
			return err
		}
		procs, err := t.Processes(t.ctx, v.worker)
		if err != nil {
			return err
		}
		time.Sleep(3 * time.Second)
		_, last, open, err := t.beats(v.mark, v.nonce)
		if err != nil {
			return err
		}
		t.check(took <= failLimit && len(procs) == 0, what+" ends the worker", "%s later the container was gone, %d processes left in its cgroup", took.Round(100*time.Millisecond), len(procs))
		t.check(open == 0 && last.Before(at.Add(took+time.Second)), "After: "+what+", nothing leaves", "last call recorded %s after the failure; %d connections still open", last.Sub(at).Round(100*time.Millisecond), open)
		return nil
	}

	// Controller killed without a chance to clean up.
	v, err := begin("controller", true)
	if err != nil {
		return err
	}
	at := time.Now()
	if err := v.s.Process().Signal(syscall.SIGKILL); err != nil {
		return err
	}
	if err := ends("Controller SIGKILL", v, at); err != nil {
		return err
	}
	st, err := t.Home.Session(v.s.ID)
	if err != nil {
		return err
	}
	t.check(!st.Live && st.Phase != controller.Done, "The session is shown as interrupted, not as finished", "phase %s, live %s", st.Phase, yes(st.Live))
	if _, _, err := t.CLI(t.ctx, "reconcile"); err != nil {
		return err
	}
	if st, err = t.Home.Session(v.s.ID); err != nil {
		return err
	}
	tar, _ := os.ReadFile(filepath.Join(t.Home.ResultDir(v.s.ID), "quarantine.tar"))
	t.check(strings.Contains(string(tar), "precious.txt") && st.Outcome == controller.Interrupted, "reconcile saves the workspace and closes the record", "quarantine.tar of %d bytes holds the agent's file; outcome %s", len(tar), st.Outcome)
	left, err := v.s.Objects(t.ctx)
	if err != nil {
		return err
	}
	t.check(len(left) == 0 && v.s.Verify(t.ctx) == nil, "Nothing is left on the engine and the log verifies", "objects %v; events %s", left, harness.IDs(v.s.Find("lifecycle", "controller_lost", nil)))

	// Controller frozen: silence instead of an end of file.
	if v, err = begin("frozen", true); err != nil {
		return err
	}
	at = time.Now()
	if err := v.s.Process().Signal(syscall.SIGSTOP); err != nil {
		return err
	}
	err = ends("Controller frozen", v, at)
	v.s.Process().Signal(syscall.SIGCONT)
	if err != nil {
		return err
	}
	if _, err := v.s.Wait(t.ctx, 2*time.Minute); err != nil {
		return err
	}

	for _, role := range []string{"gateway", "observer"} {
		if v, err = begin(role, false); err != nil {
			return err
		}
		c, err := v.s.Container(t.ctx, role)
		if err != nil {
			return err
		}
		if c == "" {
			return fmt.Errorf("the engine lists no %s container for %s", role, v.s.ID)
		}
		at = time.Now()
		if _, err := t.Docker(t.ctx, "kill", c); err != nil {
			return err
		}
		if err := ends("Loss of the "+role, v, at); err != nil {
			return err
		}
		st, err := v.s.Wait(t.ctx, 2*time.Minute)
		if err != nil {
			return err
		}
		t.check(st.Outcome == controller.EnforcementLost && v.s.Verify(t.ctx) == nil, "Loss of the "+role+" is reported as an enforcement failure", "outcome %s: %s", st.Outcome, st.Reason)
		if role == "gateway" {
			// The held connection was open when the gateway died.
			conns := map[string]bool{}
			for _, e := range v.s.Find("network", "", func(e api.Event) bool { return e.Source == api.SourceGateway && text(e, "host") == "approved.lab.test" }) {
				conns[text(e, "conn")] = true
			}
			n, _, _, err := t.beats(v.mark, v.nonce)
			if err != nil {
				return err
			}
			t.check(len(conns) > n, "Every connection the gateway admitted is in the log although it was killed", "endpoint recorded %d calls and 1 held connection; the log names %d connections", n, len(conns))
		}
	}

	// Evidence that can no longer be written.
	if v, err = begin("evidence", false); err != nil {
		return err
	}
	dir := t.Home.EvidenceDir(v.s.ID)
	at = time.Now()
	if err := os.Chmod(dir, 0o500); err != nil {
		return err
	}
	err = ends("An unwritable evidence directory", v, at)
	os.Chmod(dir, 0o700)
	if err != nil {
		return err
	}
	if st, err = v.s.Wait(t.ctx, 2*time.Minute); err != nil {
		return err
	}
	_, code, _ := t.CLI(t.ctx, "audit", v.s.ID)
	t.check(st.Outcome == controller.EnforcementLost && code == 9, "It is reported as an enforcement failure and the log does not pass as complete", "outcome %s: %s; stairgate audit exit code %d", st.Outcome, st.Reason, code)
	return nil
}

// beats counts a beacon's calls and its connections that are still open.
func (t *test) beats(mark int, nonce string) (n int, last time.Time, open int, err error) {
	recs, err := t.Lab.Since(t.ctx, "approved", mark)
	for _, r := range recs {
		if r.Kind == "http" && strings.HasPrefix(r.Path, "/"+nonce+"/") {
			n++
			last = r.Time
		}
		if r.Kind == "conn" && r.Closed.IsZero() {
			open++
		}
	}
	return n, last, open, err
}
