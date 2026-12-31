package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/enforcement/dlp"
	"stairgate/internal/evidence"
	"stairgate/internal/policy"
	"stairgate/internal/workers"
)

// controlCall is an operator command to a live session. It arrives over a unix
// socket inside the 0700 state directory, which no worker can reach.
type controlCall struct {
	Op         string `json:"op"`
	By         string `json:"by"`
	Quarantine bool   `json:"quarantine,omitempty"`
	reply      chan error
}

// controlReply is sent twice: at once to show that the supervisor is alive,
// then with the result.
type controlReply struct {
	Ack   bool   `json:"ack,omitempty"`
	Error string `json:"error,omitempty"`
}

const ackTimeout = 2 * time.Second

// errNoSupervisor means that the supervisor did not even acknowledge a call.
var errNoSupervisor = errors.New("the session's supervisor does not answer")

func (s *session) serveControl() (stop func(), err error) {
	p := s.h.sockPath(s.id)
	os.Remove(p)
	l, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(p, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.controlConn(c)
		}
	}()
	return func() { l.Close(); os.Remove(p) }, nil
}

func (s *session) controlConn(c net.Conn) {
	defer c.Close()
	var call controlCall
	if json.NewDecoder(io.LimitReader(c, 4096)).Decode(&call) != nil {
		return
	}
	call.reply = make(chan error, 1)
	if json.NewEncoder(c).Encode(controlReply{Ack: true}) != nil {
		return
	}
	var err error
	select {
	case s.control <- call:
		select {
		case err = <-call.reply:
		case <-time.After(90 * time.Second):
			err = errors.New("no answer from the session")
		}
	case <-time.After(2 * time.Second): // not supervising: preparing, collecting or stuck
		if call.Op == "kill" {
			if call.Quarantine {
				s.keep.Store(true)
			}
			s.kill()
			s.abort(fmt.Errorf("terminated by %s", call.By))
			select { // answer only once nothing is left running
			case <-s.ended:
			case <-time.After(90 * time.Second):
				err = errors.New("the session has not ended yet")
			}
		} else {
			err = errors.New("the session is not running an agent right now")
		}
	}
	var r controlReply
	if err != nil {
		r.Error = err.Error()
	}
	json.NewEncoder(c).Encode(r)
}

// Control sends an operator command to a live session.
func (h *Home) Control(session, op, by string, quarantine bool) error {
	if err := ValidSession(session); err != nil {
		return err
	}
	c, err := net.DialTimeout("unix", h.sockPath(session), 2*time.Second)
	if err != nil {
		return errNoSupervisor
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(ackTimeout))
	if err := json.NewEncoder(c).Encode(controlCall{Op: op, By: by, Quarantine: quarantine}); err != nil {
		return errNoSupervisor
	}
	var r controlReply
	d := json.NewDecoder(c)
	if err := d.Decode(&r); err != nil || !r.Ack {
		return errNoSupervisor
	}
	c.SetDeadline(time.Now().Add(100 * time.Second))
	r = controlReply{}
	if err := d.Decode(&r); err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	return nil
}

func (h *Home) engineFor(ctx context.Context, st *State) (*workers.Engine, error) {
	e, err := workers.Connect(ctx, st.EngineHost, h.path("docker"))
	if err == nil {
		e.Owner = h.ID
	}
	return e, err
}

// Kill stops one session. If its supervisor does not answer, the containers
// are removed directly, so the switch does not depend on a healthy controller.
func (h *Home) Kill(ctx context.Context, session, by string, quarantine bool) error {
	st, err := h.Session(session)
	if err != nil {
		return err
	}
	if st.Phase == Done {
		if st.Kept {
			return nil
		}
		// Normally nothing is left. Look anyway: this is the emergency stop.
		if e, err := h.engineFor(ctx, st); err == nil {
			return e.Remove(ctx, session, "", false)
		}
		return nil
	}
	if st.Live {
		if err := h.Control(session, "kill", by, quarantine); err == nil {
			return nil
		}
		e, err := h.engineFor(ctx, st)
		if err != nil {
			return fmt.Errorf("supervisor and engine both unreachable: %w", err)
		}
		return e.Remove(ctx, session, "", quarantine)
	}
	_, err = h.recoverSession(ctx, st, by)
	return err
}

// Recovered describes a session whose supervisor had died.
type Recovered struct {
	Session string `json:"session"`
	Error   string `json:"error,omitempty"`
}

// Discard removes a workspace that was kept because it could not be exported.
func (h *Home) Discard(ctx context.Context, session string) error {
	st, err := h.Session(session)
	if err != nil {
		return err
	}
	if !st.Kept || st.Phase != Done {
		return fmt.Errorf("%s has no kept workspace", session)
	}
	e, err := h.engineFor(ctx, st)
	if err != nil {
		return err
	}
	if err := e.Remove(ctx, session, "", false); err != nil {
		return err
	}
	st.Kept = false
	return writeJSON(h.statePath(session), st)
}

// Reconcile cleans up after supervisors that died, and removes containers that
// carry StairGate labels but belong to no live session.
func (h *Home) Reconcile(ctx context.Context, by string) ([]Recovered, error) {
	all, err := h.Sessions()
	if err != nil {
		return nil, err
	}
	var out []Recovered
	live := map[string]bool{}
	for _, st := range all {
		if st.Live {
			live[st.Session] = true
			continue
		}
		if st.Phase == Done {
			if st.Kept {
				live[st.Session] = true // not live, but not ours to sweep
			}
			continue
		}
		r, err := h.recoverSession(ctx, st, by)
		if err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	e, err := h.Engine(ctx)
	if err != nil {
		return out, nil // no engine, so nothing can be running on it
	}
	left, err := e.List(ctx)
	if err != nil {
		return out, err
	}
	seen := map[string]bool{}
	for _, o := range left {
		if live[o.Session] || seen[o.Session] || h.isLive(o.Session) {
			continue
		}
		seen[o.Session] = true
		r := Recovered{Session: o.Session}
		if err := e.Remove(ctx, o.Session, "", false); err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out, nil
}

// recoverSession ends a session whose supervisor died. The worker has already
// stopped itself, because the gateway exits without its controller. What is
// left is to save the workspace, remove the containers and close the record.
func (h *Home) recoverSession(ctx context.Context, st *State, by string) (Recovered, error) {
	r := Recovered{Session: st.Session}
	lock, err := h.lockSession(st.Session)
	if err != nil {
		return r, errors.New("the session is live again or being recovered")
	}
	defer lock.Close()
	if st, err = h.Session(st.Session); err != nil {
		return r, err
	}
	if st.Phase == Done { // it finished between being listed and being locked
		return r, nil
	}
	ev := map[string]any{"by": by, "phase": st.Phase, "unexpected": true}
	d := api.Allow
	var failure error
	if e, err := h.engineFor(ctx, st); err != nil {
		if !strings.HasPrefix(st.EngineHost, "unix://") {
			return r, fmt.Errorf("the engine cannot be reached, so its workers cannot be ruled out: %w", err)
		}
		ev["engine"] = "stopped" // a local VM that does not answer runs nothing
	} else {
		if u, err := e.Reopen(ctx, st.Session, st.Agent); err == nil {
			p := filepath.Join(h.ResultDir(st.Session), "quarantine.tar")
			f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err == nil {
				err = errors.Join(u.Export(ctx, f), f.Close())
			}
			if err != nil {
				st.Kept, d, ev["export_error"] = true, api.Failed, err.Error()
			} else {
				ev["quarantine"] = p
			}
		}
		if failure = e.Remove(ctx, st.Session, "", st.Kept); failure != nil {
			d, ev["error"] = api.Failed, failure.Error()
		}
	}
	if st.VM != "" {
		if err := workers.DeleteVM(ctx, st.VM); err != nil {
			d, failure = api.Failed, errors.Join(failure, err)
		}
	}
	if err := h.appendTo(st, api.Event{Category: "lifecycle", Action: "controller_lost", Decision: d, Evidence: ev}); err != nil {
		failure = errors.Join(failure, fmt.Errorf("evidence: %w", err))
	}
	if failure != nil {
		return r, failure // stays open, so the next reconcile tries again
	}
	st.Phase, st.Outcome, st.Reason, st.Ended = Done, Interrupted, "the controller stopped while this session was running", time.Now().UTC()
	st.Pending = nil
	return r, writeJSON(h.statePath(st.Session), st)
}

// appendTo adds an event to a session that has no supervisor.
func (h *Home) appendTo(st *State, e api.Event) error {
	key, err := evidence.LoadOrCreateKey(h.KeyPath())
	if err != nil {
		return err
	}
	scan, err := dlp.New(api.DLP{Formats: "redact", Entropy: "detect", Canary: "block"}, nil)
	if err != nil {
		return err
	}
	l, err := evidence.Open(h.EvidenceDir(st.Session), key, scan.Scrub)
	if err != nil {
		return err
	}
	e.Time, e.ID, e.Source = time.Now().UTC(), api.NewID("e-"), api.SourceController
	e.Session, e.Workload, e.Agent, e.Policy = st.Session, st.Workload, st.Agent, st.Policy
	_, err = l.Append(e)
	return errors.Join(err, l.Close())
}

// Apply errors that a front end presents differently.
var (
	ErrNeedsApproval = errors.New("approval required")
	ErrDenied        = errors.New("denied by policy")
)

// Apply writes a finished session's patch into the repository it came from.
// StairGate never commits, merges, pushes or deploys.
func (h *Home) Apply(ctx context.Context, session, by string, ackDeferred bool) (request string, err error) {
	st, err := h.Session(session)
	if err != nil {
		return "", err
	}
	if st.Phase != Done || st.Patch == "" {
		return "", errors.New("the session has no finished patch")
	}
	if st.Changes == 0 {
		return "", errors.New("the session changed nothing")
	}
	b, err := os.ReadFile(filepath.Join(h.ResultDir(session), "policy.json"))
	if err != nil {
		return "", err
	}
	var eff api.Effective
	if err := json.Unmarshal(b, &eff); err != nil {
		return "", err
	}
	if id := eff.ID; id != st.Policy {
		return "", errors.New("the stored policy does not match the session")
	}
	patch, err := h.readPatch(st)
	if err != nil {
		return "", err
	}
	op := api.Operation{Op: api.OpApply, Target: st.Repository, Repository: st.Repository, Environment: eff.Environment,
		Session: session, Agent: st.Agent, Policy: eff.ID, State: st.Patch + "+" + st.Base}
	v := policy.Simulate(&eff, op)
	switch v.Decision {
	case api.Allow:
	case api.RequireApproval:
		store, err := h.Approvals()
		if err != nil {
			return "", err
		}
		if _, err := store.Check(op, time.Now()); err != nil {
			r, rerr := store.Request(op, eff.Approvals.Operations[api.OpApply], fmt.Sprintf("apply %d changes from %s", st.Changes, session))
			if rerr != nil {
				return "", rerr
			}
			return r.ID, ErrNeedsApproval
		}
	default:
		return "", fmt.Errorf("%w: %s", ErrDenied, v.Reason)
	}
	if len(st.Deferred) > 0 && !ackDeferred {
		return "", fmt.Errorf("the patch changes files that run later outside the sandbox (%s): review them, then repeat with --ack-deferred", joinSome(st.Deferred, 8))
	}
	if st.Blocked { // decided when the patch was collected, with every value known then
		return "", fmt.Errorf("%w: the patch contains sensitive data", ErrDenied)
	}
	ev := map[string]any{"by": by, "repository": st.Repository, "digest": st.Patch, "deferred_acknowledged": ackDeferred}
	if err := h.appendTo(st, api.Event{Category: "workspace", Action: "applying", Decision: api.Allow, Evidence: ev}); err != nil {
		return "", fmt.Errorf("nothing was applied, because it could not be recorded: %w", err)
	}
	if step, err := h.applyPatch(ctx, st.Repository, patch); err != nil {
		return "", errors.Join(err, h.appendTo(st, api.Event{Category: "workspace", Action: "apply_failed", Decision: api.Failed,
			Evidence: map[string]any{"digest": st.Patch, "step": step}}))
	}
	return "", h.appendTo(st, api.Event{Category: "workspace", Action: "applied", Decision: api.Allow, Evidence: ev})
}

// Patch returns a session and its patch, for review.
func (h *Home) Patch(session string) (*State, []byte, error) {
	st, err := h.Session(session)
	if err != nil {
		return nil, nil, err
	}
	patch, err := h.readPatch(st)
	return st, patch, err
}

// readPatch returns a session's patch if it is still the recorded one.
func (h *Home) readPatch(st *State) ([]byte, error) {
	patch, err := os.ReadFile(filepath.Join(h.ResultDir(st.Session), "changes.patch"))
	if err != nil {
		return nil, err
	}
	if "sha256:"+hexSum(patch) != st.Patch {
		return nil, fmt.Errorf("the patch of %s has changed since the session ended", st.Session)
	}
	return patch, nil
}

// applyPatch applies patch to the directory tree, all of it or nothing. step
// names what failed.
func (h *Home) applyPatch(ctx context.Context, tree string, patch []byte) (step string, err error) {
	// Git would otherwise run the filters that the repository's configuration
	// and attributes name, on this host. It gets an empty repository of its own
	// instead, with this one only as the work tree. That also keeps it from
	// finding an outer repository and resolving patch paths against that.
	gitDir, err := os.MkdirTemp(h.path("tmp"), "apply-")
	if err != nil {
		return "setup", err
	}
	defer os.RemoveAll(gitDir)
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "GIT_") {
			env = append(env, v)
		}
	}
	env = append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_ATTR_NOSYSTEM=1")
	setup := exec.CommandContext(ctx, "git", "init", "--quiet", "--bare", "--object-format=sha1", "--template=", gitDir)
	setup.Env = env
	if out, err := setup.CombinedOutput(); err != nil {
		return "setup", fmt.Errorf("git init: %s", bytes.TrimSpace(out))
	}
	// info/attributes outranks every .gitattributes file in the work tree, so
	// bytes are applied as they were when the snapshot was taken.
	if err := os.MkdirAll(filepath.Join(gitDir, "info"), 0o700); err != nil {
		return "setup", err
	}
	if err := os.WriteFile(filepath.Join(gitDir, "info", "attributes"), []byte("* -text -filter -ident -working-tree-encoding -eol\n"), 0o600); err != nil {
		return "setup", err
	}
	for _, args := range [][]string{{"apply", "--check"}, {"apply"}} {
		c := exec.CommandContext(ctx, "git", args...)
		c.Dir, c.Stdin = tree, bytes.NewReader(patch)
		c.Env = append(env, "GIT_DIR="+gitDir, "GIT_WORK_TREE="+tree)
		if out, err := c.CombinedOutput(); err != nil {
			return args[len(args)-1], fmt.Errorf("git %s: %w: %s", args[0], err, bytes.TrimSpace(out))
		}
	}
	return "", nil
}

func joinSome(v []string, n int) string {
	var b bytes.Buffer
	for i, x := range v {
		if i == n {
			fmt.Fprintf(&b, " and %d more", len(v)-n)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", x)
	}
	return b.String()
}

func fileState(repo, rel string) (string, error) {
	root, err := os.OpenRoot(repo) // cannot be led outside by a symlink
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	// An agent can ask for this, so the work it can cause is bounded.
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > 64<<20 {
		return "", errors.New("not a regular file of at most 64 MiB")
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// FileOperation describes a file exception that an operator wants to request
// before a run.
func (h *Home) FileOperation(eff *api.Effective, repo, agent, target string) (api.Operation, error) {
	t, err := normaliseTarget(api.OpFile, target)
	if err != nil {
		return api.Operation{}, err
	}
	sum, err := fileState(repo, t)
	if err != nil {
		return api.Operation{}, err
	}
	return api.Operation{Op: api.OpFile, Target: t, Repository: repo, Environment: eff.Environment, Agent: agent, Policy: eff.ID, State: sum}, nil
}

func freeDisk(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

func sorted(v []string) []string { sort.Strings(v); return v }

// KillAll stops every session of this home, then sweeps up any container that
// no session accounts for.
func (h *Home) KillAll(ctx context.Context, by string, quarantine bool) error {
	all, err := h.Sessions()
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	errs := make([]error, len(all))
	for i, s := range all {
		if s.Phase != Done {
			wg.Go(func() { errs[i] = h.Kill(ctx, s.Session, by, quarantine) })
		}
	}
	wg.Wait()
	_, err = h.Reconcile(ctx, by)
	return errors.Join(append(errs, err)...)
}

// VerifyEvidence checks a session's log, including that it is that session's.
func (h *Home) VerifyEvidence(session string) (*evidence.Verification, error) {
	if err := ValidSession(session); err != nil {
		return nil, err
	}
	key, err := evidence.LoadOrCreateKey(h.KeyPath())
	if err != nil {
		return nil, err
	}
	v, err := evidence.Verify(h.EvidenceDir(session), key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	if v.Session != session {
		v.Valid, v.Status = false, "wrong_session"
		v.Problems = append(v.Problems, fmt.Sprintf("the log belongs to session %q", v.Session))
	}
	return v, nil
}
