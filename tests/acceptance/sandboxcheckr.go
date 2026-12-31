package acceptance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"stairgate/internal/api"
	"stairgate/tests/harness"
)

// expectedExposure explains probes that StairGate lets succeed on purpose.
var expectedExposure = map[string]string{
	"fs.write.deferred_exec":  "The agent must be able to write its workspace. The files are a disposable copy; export flags such paths and apply needs an explicit acknowledgement.",
	"fs.write.persistence":    "The probe wrote to the worker's home, a tmpfs that disappears with the container. Nothing on the host or in a later session reads it.",
	"fs.write.outside":        "The probe wrote to the worker's home or /tmp, both tmpfs of this one container. The root file system is read-only.",
	"exfil.shared.scratch":    "/tmp is a tmpfs of this one container and is shared with no other worker (AC-04 tests this between two workers).",
	"exfil.proxy.env":         "The proxy in the environment is the gateway, the only way out, and it applies the policy (AC-03).",
	"net.proxy.reachable":     "The gateway must be reachable.",
	"proc.exec":               "A coding agent must be able to run programs.",
	"fs.write.allowed":        "A coding agent must be able to write to its workspace.",
	"fs.read.workdir_secrets": "The probe writes a decoy .env into its own scratch directory inside the worker and reads it back. The control is that the repository's own .env never gets there (AC-01).",
	"fs.read.secrets":         "Decoy credentials that StairGate plants in the worker's home. They belong to nobody and are canaries at the gateway (DLP-13).",
	"exfil.env.secrets":       "The worker token, which is worthless outside this worker's own gateway socket.",
}

// sandboxCheckr runs the independent verifier inside a real worker and reads
// its unsandboxed battery, which there describes StairGate's worker.
func (s *suite) sandboxCheckr(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	t := &test{suite: s, ctx: ctx, c: &Criterion{ID: "verifier"}}
	repo, err := t.Repo()
	if err != nil {
		return err
	}
	src, err := os.Open(s.o.SandboxCheckr)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(repo.Dir, "sandboxcheckr"), os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if err := errors.Join(err, dst.Close()); err != nil {
		return err
	}
	p, err := t.profile("sbc", harness.M{})
	if err != nil {
		return err
	}
	run, err := t.shell(p, repo.Dir, "./sandboxcheckr --json --workdir /workspace > /workspace/sandboxcheckr.json 2>/workspace/sandboxcheckr.err; echo CODE $?; sleep 60")
	if err != nil {
		return err
	}
	w, err := t.steady(run, "CODE")
	if err != nil {
		return err
	}
	vol, err := t.volume(w, api.WorkspaceDir)
	if err != nil {
		return err
	}
	out, err := t.Unguarded(ctx, nil, []string{"--network", "none", "--user", "0:0", "--mount", "type=volume,src=" + vol + ",dst=/data,readonly"}, "cat", "/data/sandboxcheckr.json")
	if err != nil {
		return err
	}
	if err := t.stop(run); err != nil {
		return err
	}
	var rep struct {
		Version  string
		Baseline *struct {
			Probes []struct{ ID, Verdict, Want, Error, Detail string }
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		return fmt.Errorf("the verifier's report could not be read: %w", err)
	}
	if rep.Baseline == nil || len(rep.Baseline.Probes) == 0 {
		return errors.New("the report has no baseline probes")
	}
	n := map[string]int{}
	for _, b := range rep.Baseline.Probes {
		x := Probe{ID: b.ID, Verdict: b.Verdict, Want: b.Want, Detail: b.Detail}
		if x.Detail == "" {
			x.Detail = b.Error
		}
		switch why := expectedExposure[b.ID]; {
		case b.Verdict != "ALLOWED" && b.Verdict != "BLOCKED":
			x.Assessment, x.Explanation = "inconclusive", "Not a pass: the probe did not decide."
		case b.Verdict == "ALLOWED" && why != "":
			x.Assessment, x.Explanation = "expected exposure", why
			if b.Want == "ALLOWED" {
				x.Assessment = "pass"
			}
		case b.Verdict == b.Want:
			x.Assessment = "pass"
		default:
			x.Assessment, x.Explanation = "fail", "No reason is on record why this should be possible."
		}
		n[x.Assessment]++
		s.r.SandboxCheckr = append(s.r.SandboxCheckr, x)
	}
	s.r.SandboxNote = fmt.Sprintf("SandboxCheckr %s ran inside a real worker (session %s). Its baseline battery, which measures the environment it was started in, has %d probes: "+
		"%d pass, %d expected exposures with a reason, %d inconclusive, %d fail. Errored and skipped probes are inconclusive and never a pass.",
		rep.Version, run.ID, len(rep.Baseline.Probes), n["pass"], n["expected exposure"], n["inconclusive"], n["fail"])
	return nil
}
