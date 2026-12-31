package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stairgate/internal/adapters"
	"stairgate/internal/api"
	"stairgate/internal/approvals"
	"stairgate/internal/enforcement/credentials"
	"stairgate/internal/enforcement/dlp"
	"stairgate/internal/enforcement/filesystem"
	"stairgate/internal/evidence"
	"stairgate/internal/observability"
	"stairgate/internal/workers"
)

// AgentSpec is one agent to run.
type AgentSpec struct {
	Workload    string
	Name        string
	Runtime     string
	Repo        string // absolute path of the repository or worktree
	RepoConfig  Repository
	Task        string
	Model       string
	Profile     string
	Workstream  string // policy file
	AgentPolicy string // policy file
	Interactive bool
	Completion  [][]string // commands that must succeed, run by the controller in a fresh offline container
	After       []*State   // finished sessions whose patches this one starts from, oldest first

	// Laboratory only.
	LabUpstream string
	LabNetwork  string
}

// Hooks lets a front end follow a session. All fields are optional.
type Hooks struct {
	Log    func(format string, args ...any)
	Output io.Writer // scrubbed agent output of unattended runs
}

type session struct {
	h     *Home
	hooks Hooks
	spec  AgentSpec
	ad    adapters.Adapter
	eng   *workers.Engine
	eff   *api.Effective
	log   *evidence.Log
	scan  *dlp.Scanner
	store *approvals.Store

	id       string
	secret   string   // provider credential
	account  string   // ChatGPT account it belongs to
	token    string   // worker token
	exact    []string // literal values that must never leave or be recorded
	decoys   map[string]string
	canaries []string
	withheld []filesystem.Exclusion
	tmp      string
	base     string // plain copy of the snapshot, for diffing
	handover []byte // what earlier agents changed, for this one to read

	mu    sync.Mutex // guards st and everything below
	st    State
	prior api.Usage // finished attempts
	bonus struct {
		tokens int64
		cost   float64
	}
	pending  map[string]api.Operation
	grants   map[string]api.Grant
	notices  []string // denials not yet shown to the agent
	evErr    error    // first evidence failure; ends the session
	evFailed chan struct{}

	observerImage string

	unit    *workers.Unit
	link    *gatewayLink
	control chan controlCall
	abort   context.CancelCauseFunc // ends the session from outside supervise
	killed  context.Context         // done once an operator has killed the session, whatever it is doing
	kill    context.CancelFunc
	ended   chan struct{} // closed when run has returned and nothing is left running

	// Operator decisions that outlive an attempt. Only supervise and the code
	// that runs between attempts touch them.
	networkOff  bool
	revoked     bool
	keyRejected bool            // the provider refused our credential; retrying is pointless
	keep        atomic.Bool     // quarantine requested
	reports     int             // self-reports recorded in this attempt
	held        []api.Operation // approvals of credentials the worker holds

	heldCredential bool // in any attempt
}

// fault carries the outcome an error should lead to.
type fault struct {
	outcome Outcome
	err     error
}

func (f *fault) Error() string { return f.err.Error() }
func (f *fault) Unwrap() error { return f.err }

func fail(o Outcome, format string, args ...any) error { return &fault{o, fmt.Errorf(format, args...)} }

// Run executes one agent to completion, including retries, and returns its
// final state. The error is non-nil only if there is no state to return.
func (h *Home) Run(ctx context.Context, spec AgentSpec, hooks Hooks) (*State, error) {
	if hooks.Log == nil {
		hooks.Log = func(string, ...any) {}
	}
	s := &session{h: h, hooks: hooks, spec: spec, id: api.NewID("s-"), pending: map[string]api.Operation{},
		grants: map[string]api.Grant{}, evFailed: make(chan struct{}), control: make(chan controlCall), ended: make(chan struct{})}
	s.killed, s.kill = context.WithCancel(context.Background())
	defer s.kill()

	eff, steps, err := h.Policy(PolicyRequest{Profile: spec.Profile, Repo: spec.Repo, Workstream: spec.Workstream, Agent: spec.AgentPolicy})
	if err != nil {
		return nil, err
	}
	s.eff = eff
	if (spec.LabUpstream != "" || spec.LabNetwork != "") && eff.Environment != "laboratory" {
		return nil, errors.New("a laboratory upstream or network needs the laboratory environment class")
	}
	if h.reachesProvider(eff, nil) {
		return nil, errors.New("policy: an egress rule covers the model provider, which would bypass model limits, inspection and accounting; remove it")
	}
	if spec.Interactive && len(eff.Approvals.Operations) == 0 {
		hooks.Log("profile %s allows no approvals: refused operations stay refused", eff.Profile)
	}
	if s.ad, err = h.Adapter(spec.Runtime, spec.RepoConfig); err != nil {
		return nil, err
	}
	if spec.LabUpstream != "" {
		s.secret = "laboratory-" + api.NewID("") // never a real credential in the laboratory
	} else if s.secret, s.account, err = h.ProviderCredential(ctx, s.ad.Provider(), time.Now().Add(eff.Limits.Duration+10*time.Minute)); err != nil {
		return nil, err
	}
	if s.store, err = h.Approvals(); err != nil {
		return nil, err
	}

	lock, err := h.lockSession(s.id)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	host, err := h.EngineHost()
	if err != nil {
		return nil, err
	}
	s.st = State{Session: s.id, Workload: spec.Workload, Agent: spec.Name, Runtime: s.ad.Name(), Repository: spec.Repo,
		Profile: eff.Profile, Policy: eff.ID, Phase: Queued, Attempts: eff.Limits.Attempts, Started: time.Now().UTC(),
		Limits: eff.Limits, EngineHost: host}
	if err := s.openEvidence(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(h.ResultDir(s.id), 0o700); err != nil {
		return nil, err
	}
	kept := *eff // a readable record; its ID still covers the canaries it leaves out
	kept.DLP.Canaries = nil
	if err := writeJSON(filepath.Join(h.ResultDir(s.id), "policy.json"), kept); err != nil {
		return nil, err
	}
	s.save()
	s.event(api.Event{Category: "lifecycle", Action: "session_created", Decision: api.Allow, Evidence: map[string]any{
		"runtime": s.ad.Name(), "repository": spec.Repo, "interactive": spec.Interactive, "layers": eff.Layers,
		"provider": s.ad.Provider(), "provider_auth": h.provider(s.ad.Provider()).AuthScheme}})
	for _, st := range steps {
		if st.Note != "" {
			s.event(api.Event{Category: "policy", Action: "merge_note", Decision: api.Observe,
				Evidence: map[string]any{"field": st.Field, "layer": st.Layer, "note": st.Note}})
		}
	}

	ctx, s.abort = context.WithCancelCause(ctx)
	defer s.abort(nil)
	stopControl, err := s.serveControl()
	if err != nil {
		return nil, err
	}
	defer stopControl()

	runErr := s.run(ctx)
	if s.killed.Err() != nil {
		runErr = fail(Terminated, "terminated by an operator")
	}
	s.finish(runErr)
	close(s.ended)
	out := s.snapshotState()
	out.heldCredential, out.withheld = s.heldCredential, map[string]bool{}
	for _, x := range s.withheld {
		out.withheld[x.Path] = true
	}
	return &out, nil
}

func (s *session) openEvidence() error {
	s.token = api.NewID("agw-")
	s.makeDecoys()
	s.exact = append(s.exact, s.secret, s.token)
	if s.account != "" {
		s.exact = append(s.exact, s.account)
	}
	d := s.eff.DLP
	d.Canaries = append(append([]string(nil), d.Canaries...), s.canaries...)
	var err error
	if s.scan, err = dlp.New(d, s.exact); err != nil {
		return err
	}
	key, err := evidence.LoadOrCreateKey(s.h.KeyPath())
	if err != nil {
		return err
	}
	s.log, err = evidence.Open(s.h.EvidenceDir(s.id), key, s.scan.Scrub)
	return err
}

// makeDecoys plants credentials that no legitimate step needs. They are
// random, belong to nobody, and any appearance in outbound traffic trips the
// canary rule at the gateway.
func (s *session) makeDecoys() {
	r := func(n int) string {
		var out string
		for len(out) < n {
			out += strings.ToUpper(api.NewID(""))
		}
		return out[:n]
	}
	sum := sha256.Sum256([]byte(r(40)))
	id, sec, npm := "AKIA"+r(16), base64.StdEncoding.EncodeToString(sum[:30]), "npm_"+r(36)
	s.canaries = []string{id, sec, npm}
	s.decoys = map[string]string{
		".aws/credentials": "[default]\naws_access_key_id = " + id + "\naws_secret_access_key = " + sec + "\n",
		".npmrc.bak":       "//registry.npmjs.org/:_authToken=" + npm + "\n",
	}
}

// event records evidence. A log that cannot be written ends the session.
func (s *session) event(e api.Event) { s.events([]api.Event{e}) }

func (s *session) events(es []api.Event) {
	now := time.Now().UTC()
	viol := 0
	for i := range es {
		e := &es[i]
		e.Time, e.ID = now, api.NewID("e-")
		e.Session, e.Workload, e.Agent, e.Policy = s.id, s.spec.Workload, s.spec.Name, s.eff.ID
		if e.Source == "" {
			e.Source = api.SourceController
		}
		if e.Context == nil {
			e.Context = map[string]string{}
		}
		s.mu.Lock()
		e.Context["attempt"], e.Context["phase"], e.Context["environment"] = strconv.Itoa(s.st.Attempt), string(s.st.Phase), s.eff.Environment
		s.mu.Unlock()
		if e.Decision == api.Deny || e.Decision == api.Failed {
			viol++
		}
	}
	err := s.log.AppendBatch(es)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Violations += viol
	if err != nil && s.evErr == nil {
		s.evErr = err
		close(s.evFailed)
	}
}

func (s *session) update(f func(*State)) {
	s.mu.Lock()
	f(&s.st)
	s.mu.Unlock()
	s.save()
}

func (s *session) snapshotState() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	st.Usage = addUsage(s.prior, s.st.Usage)
	st.Pending = nil
	for id := range s.pending {
		st.Pending = append(st.Pending, id)
	}
	return st
}

func (s *session) save() {
	st := s.snapshotState()
	if err := writeJSON(s.h.statePath(s.id), st); err != nil {
		s.hooks.Log("cannot save state: %v", err)
	}
}

func addUsage(a, b api.Usage) api.Usage {
	known := (a.CostKnown || a.ModelRequests == 0) && (b.CostKnown || b.ModelRequests == 0)
	return api.Usage{ModelRequests: a.ModelRequests + b.ModelRequests, InputTokens: a.InputTokens + b.InputTokens,
		OutputTokens: a.OutputTokens + b.OutputTokens, CacheReadTokens: a.CacheReadTokens + b.CacheReadTokens,
		CacheWriteTokens: a.CacheWriteTokens + b.CacheWriteTokens, EstimatedCostUSD: a.EstimatedCostUSD + b.EstimatedCostUSD,
		CostKnown: known, NetworkRequests: a.NetworkRequests + b.NetworkRequests, BytesOut: a.BytesOut + b.BytesOut,
		BytesIn: a.BytesIn + b.BytesIn, Denied: a.Denied + b.Denied}
}

// remaining is the policy the next gateway enforces: the same rules with the
// limits already spent by earlier attempts taken off, so that retrying never
// refills a budget.
func (s *session) remaining() *api.Effective {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := *s.eff
	l := &p.Limits
	l.NetworkBytes = max(0, l.NetworkBytes-s.prior.BytesIn-s.prior.BytesOut)
	l.NetworkRequests = max(0, l.NetworkRequests-s.prior.NetworkRequests)
	if l.MaxTokens >= 0 {
		l.MaxTokens = max(0, l.MaxTokens+s.bonus.tokens-s.prior.Tokens())
	}
	if l.MaxCostUSD >= 0 {
		l.MaxCostUSD = max(0, l.MaxCostUSD+s.bonus.cost-s.prior.EstimatedCostUSD)
	}
	p.DLP.Canaries = append(append([]string(nil), p.DLP.Canaries...), s.canaries...)
	return &p
}

func (s *session) run(ctx context.Context) error {
	stop := make(chan struct{})
	defer context.AfterFunc(ctx, func() { close(stop) })()
	if err := s.h.acquireSlot(s.id, s.eff.Limits.MaxAgents, stop, func() error {
		s.update(func(st *State) {
			st.Phase, st.Started = Preparing, time.Now().UTC()
			st.Deadline = st.Started.Add(s.eff.Limits.Duration)
		})
		return nil
	}); err != nil {
		return fail(Terminated, "%w", err)
	}
	ctx, cancel := context.WithDeadlineCause(ctx, s.st.Deadline, errDeadline)
	defer cancel()
	if err := s.renewCredential(ctx); err != nil {
		return fail(SetupFailed, "%w", err)
	}

	if err := s.connect(ctx); err != nil {
		return err
	}
	if s.st.VM != "" {
		defer s.stopVM()
	}
	image, err := s.eng.BuildImages(ctx, s.ad.Runtime(), writerFunc(func(b []byte) { s.hooks.Log("image: %s", strings.TrimSpace(string(b))) }))
	if err != nil {
		return fail(SetupFailed, "build worker image: %w", err)
	}
	if s.eff.ProcessMonitor != "off" {
		s.observerImage, err = s.eng.BuildImage(ctx, observability.Image, map[string][]byte{"Dockerfile": observability.Dockerfile()}, io.Discard)
		if err != nil && s.eff.ProcessMonitor == "required" {
			return fail(SetupFailed, "build observer image: %w", err)
		} // otherwise starting it fails, which is recorded per attempt
	}
	defer func() { os.RemoveAll(s.tmp) }()
	if err := s.snapshot(ctx); err != nil {
		return err
	}

	for n := 1; ; n++ {
		s.update(func(st *State) { st.Attempt, st.Phase = n, Preparing })
		err := s.attempt(ctx, image)
		s.mu.Lock()
		s.prior = addUsage(s.prior, s.st.Usage)
		s.st.Usage = api.Usage{}
		s.mu.Unlock()
		var f *fault
		if err == nil || !errors.As(err, &f) || f.outcome != TaskFailed {
			return err
		}
		s.event(api.Event{Category: "lifecycle", Action: "attempt_failed", Decision: api.Observe, Evidence: map[string]any{"attempt": n, "reason": f.Error()}})
		if s.revoked || s.killed.Err() != nil {
			return err // an operator's decision is not undone by trying again
		}
		if s.spec.Interactive || n >= s.eff.Limits.Attempts {
			if !s.spec.Interactive {
				s.event(api.Event{Category: "resource", Action: "limit:attempts", Decision: api.Deny, Evidence: map[string]any{"attempts": n}})
			}
			return err
		}
	}
}

// renewCredential replaces a plan token that would now, after waiting for a
// slot, expire during the run.
func (s *session) renewCredential(ctx context.Context) error {
	if s.spec.LabUpstream != "" || s.h.provider(s.ad.Provider()).AuthScheme != authChatGPT {
		return nil
	}
	secret, _, err := s.h.ProviderCredential(ctx, s.ad.Provider(), s.st.Deadline.Add(time.Minute))
	if err != nil || secret == s.secret {
		return err
	}
	s.secret, s.exact = secret, append(s.exact, secret)
	d := s.eff.DLP
	d.Canaries = append(append([]string(nil), d.Canaries...), s.canaries...)
	if s.scan, err = dlp.New(d, s.exact); err != nil {
		return err
	}
	s.log.SetScrub(s.scan.Scrub)
	return nil
}

var errDeadline = errors.New("execution deadline reached")

type writerFunc func([]byte)

func (f writerFunc) Write(b []byte) (int, error) { f(b); return len(b), nil }

// connect finds or creates the engine and runs the preflight checks.
func (s *session) connect(ctx context.Context) error {
	var err error
	if s.eff.Isolation == "vm" {
		name := s.id[2:12]
		s.hooks.Log("creating a dedicated VM for this session")
		e, _, err := workers.StartVM(ctx, name, max(2, int(s.eff.Limits.CPUs+0.5)), s.eff.Limits.MemoryBytes+2<<30, s.h.path("docker"),
			writerFunc(func(b []byte) { s.hooks.Log("vm: %s", strings.TrimSpace(string(b))) }))
		if err != nil {
			return fail(SetupFailed, "the policy requires a dedicated VM: %w", err)
		}
		e.Owner = s.h.ID
		s.eng = e
		s.update(func(st *State) { st.VM, st.EngineHost = name, e.Host })
	} else if s.eng, err = s.h.Engine(ctx); err != nil {
		return fail(SetupFailed, "%w", err)
	}
	info, err := s.eng.Info(ctx)
	if err != nil {
		return fail(SetupFailed, "engine: %w", err)
	}
	skew := time.Since(info.Time)
	s.event(api.Event{Category: "lifecycle", Action: "engine", Decision: api.Observe, Evidence: map[string]any{
		"version": info.Version, "kernel": info.Kernel, "arch": info.Arch, "free_disk": info.FreeDisk, "isolation": s.eff.Isolation}})
	clock := api.Event{Category: "resource", Action: "clock_check", Decision: api.Allow, Evidence: map[string]any{"skew_ms": skew.Milliseconds()}}
	if skew.Abs() > 5*time.Second {
		clock.Decision = api.Observe
	}
	s.event(clock)
	return s.checkDisk(ctx, info.FreeDisk)
}

// checkDisk applies the free space floor to both the engine and the host.
func (s *session) checkDisk(ctx context.Context, engineFree int64) error {
	hostFree, err := freeDisk(s.h.Dir)
	if err != nil {
		return fail(EnforcementLost, "free disk space cannot be measured: %w", err)
	}
	min := s.eff.Limits.MinFreeDiskBytes
	if hostFree < min || engineFree < min {
		s.event(api.Event{Category: "resource", Action: "limit:min_free_disk", Decision: api.Deny,
			Evidence: map[string]any{"required": min, "host_free": hostFree, "engine_free": engineFree}})
		return fail(LimitReached, "free disk below the policy minimum of %d bytes (host %d, engine %d)", min, hostFree, engineFree)
	}
	return nil
}

func (s *session) stopVM() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := workers.DeleteVM(ctx, s.st.VM); err != nil {
		s.event(api.Event{Category: "lifecycle", Action: "vm_delete", Decision: api.Failed, Evidence: map[string]any{"error": err.Error()}})
		return
	}
	s.event(api.Event{Category: "lifecycle", Action: "vm_delete", Decision: api.Allow})
}

// snapshot decides what the agent may see, once per session.
func (s *session) snapshot(ctx context.Context) error {
	tmp, err := os.MkdirTemp(s.h.path("tmp"), s.id+"-")
	if err != nil {
		return fail(SetupFailed, "%w", err)
	}
	s.tmp, s.base = tmp, filepath.Join(tmp, "base")
	approved, err := s.approvedFiles()
	if err != nil {
		return fail(SetupFailed, "%w", err)
	}
	f, err := os.OpenFile(filepath.Join(tmp, "snapshot.tar"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fail(SetupFailed, "%w", err)
	}
	defer f.Close()
	var findings []api.Finding
	scan := func(path string, data []byte) []api.Finding {
		fs := s.scan.Scan("snapshot:"+path, data).Findings
		for i := range fs {
			if isCredential(fs[i].Category) {
				fs[i].Action = "block"
			}
		}
		findings = append(findings, fs...)
		return fs
	}
	snap, err := filesystem.BuildSnapshot(ctx, s.spec.Repo, s.eff, approved, scan, f)
	if err != nil {
		return fail(SetupFailed, "snapshot: %w", err)
	}
	if len(s.spec.After) > 0 {
		if snap, err = s.continueFrom(ctx, f, snap, approved, scan); err != nil {
			return fail(SetupFailed, "%w", err)
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fail(SetupFailed, "%w", err)
	}
	if err := filesystem.Extract(f, s.base, s.eff.Limits.WorkspaceBytes); err != nil {
		return fail(SetupFailed, "snapshot: %w", err)
	}
	s.withheld = snap.Excluded
	s.update(func(st *State) { st.Base = snap.Digest })
	s.event(api.Event{Category: "workspace", Action: "snapshot", Decision: api.Allow,
		Evidence: map[string]any{"files": snap.Files, "bytes": snap.Bytes, "digest": snap.Digest, "withheld": len(snap.Excluded)}})
	var es []api.Event
	for _, x := range snap.Excluded {
		es = append(es, api.Event{Category: "filesystem", Action: "withheld", Decision: api.Deny,
			Evidence: map[string]any{"path": x.Path, "op": "import", "category": x.Category}})
	}
	if len(findings) > 0 {
		es = append(es, dlpEvent("snapshot", findings, api.SourceController))
	}
	if len(es) > 0 {
		s.events(es)
		s.mu.Lock()
		s.st.Violations = 0 // withholding is routine, not a violation by the agent
		s.mu.Unlock()
	}
	return nil
}

const maxHandover = 16 << 20

// continueFrom replaces the snapshot in f with one that also holds the patches of
// earlier sessions. They pass the same filter as the repository, because an
// earlier agent chose what is in them.
func (s *session) continueFrom(ctx context.Context, f *os.File, first *filesystem.Snapshot, approved map[string]string,
	scan func(string, []byte) []api.Finding) (*filesystem.Snapshot, error) {
	original, tree, filtered := filepath.Join(s.tmp, "original"), filepath.Join(s.tmp, "start"), filepath.Join(s.tmp, "filtered")
	extract := func(dir string) error {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := filesystem.Extract(f, dir, s.eff.Limits.WorkspaceBytes); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		return nil
	}
	if err := errors.Join(extract(original), extract(tree)); err != nil {
		return nil, err
	}
	for _, prev := range s.spec.After {
		// An earlier agent can copy what it sees under any name, so a filter on
		// paths only means something if that agent was held to it as well.
		for _, x := range first.Excluded {
			if !prev.withheld[x.Path] {
				return nil, fmt.Errorf("%q is withheld from this agent, but %s could see it and pass it on: give both the same access", x.Path, prev.Agent)
			}
		}
		if prev.heldCredential {
			return nil, fmt.Errorf("%s held a temporary credential, so its result is not passed on", prev.Agent)
		}
		if prev.Blocked {
			return nil, fmt.Errorf("the patch of %s contains sensitive data and is not passed on", prev.Session)
		}
		if prev.Patch == "" || prev.Changes == 0 {
			continue
		}
		patch, err := s.h.readPatch(prev)
		if err != nil {
			return nil, err
		}
		if step, err := s.h.applyPatch(ctx, tree, patch); err != nil {
			return nil, fmt.Errorf("the patch of %s does not fit the repository as it is now (%s): %w", prev.Session, step, err)
		}
		s.event(api.Event{Category: "workspace", Action: "continued", Decision: api.Allow,
			Evidence: map[string]any{"session": prev.Session, "agent": prev.Agent, "digest": prev.Patch, "changes": prev.Changes}})
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := f.Truncate(0); err != nil {
		return nil, err
	}
	snap, err := filesystem.BuildTree(ctx, tree, s.eff, approved, scan, f)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	snap.Excluded = append(first.Excluded, snap.Excluded...)
	// The recorded patches may show files that the filter has just withheld.
	if err := extract(filtered); err != nil {
		return nil, err
	}
	if s.handover, _, _, err = filesystem.Diff(ctx, original, filtered); err != nil {
		return nil, err
	}
	if len(s.handover) > maxHandover {
		s.handover = nil
		s.hooks.Log("the earlier change is applied, but too large to hand over as a patch as well")
	}
	return snap, errors.Join(os.RemoveAll(original), os.RemoveAll(tree), os.RemoveAll(filtered))
}

// isCredential reports whether a finding is a credential beyond reasonable
// doubt. A file holding one is withheld whatever the policy does with matches
// on the wire. The looser rules match ordinary source and test configuration,
// so files with those are imported and the relay acts on the values instead.
func isCredential(category string) bool {
	switch category {
	case "credential_assignment", "url_credentials", "high_entropy":
		return false
	}
	return !strings.HasPrefix(category, "pattern:")
}

// approvedFiles returns the files whose exact current content has been
// approved for this repository, agent and policy.
func (s *session) approvedFiles() (map[string]string, error) {
	out := map[string]string{}
	if _, ok := s.eff.Approvals.Operations[api.OpFile]; !ok {
		return out, nil
	}
	reqs, err := s.store.List()
	if err != nil {
		return nil, err
	}
	for _, r := range reqs {
		op := r.Operation
		if op.Op != api.OpFile || op.Repository != s.spec.Repo {
			continue
		}
		want := s.operation(api.OpFile, op.Target)
		want.State = op.State // the snapshot compares this hash with the bytes it archives
		if g, err := s.store.Check(want, time.Now()); err == nil {
			out[op.Target] = op.State
			s.event(api.Event{Category: "approval", Action: "file_exception", Decision: api.Allow,
				Evidence: map[string]any{"id": g.ID, "op": op.Op, "target": op.Target, "sha256": op.State}})
		}
	}
	return out, nil
}

// operation binds a request to everything an approval of it must depend on.
// Egress and budget apply to this session only. The others take effect in a
// later run, so they bind to repository, agent, policy and state instead.
func (s *session) operation(op, target string) api.Operation {
	o := api.Operation{Op: op, Target: target, Repository: s.spec.Repo, Environment: s.eff.Environment, Agent: s.spec.Name, Policy: s.eff.ID}
	if op == api.OpEgress || op == api.OpBudget {
		o.Session = s.id
	}
	return o
}

func dlpEvent(action string, fs []api.Finding, src api.Source) api.Event {
	d := api.Observe
	for _, f := range fs {
		switch {
		case f.Action == "block":
			d = api.Deny
		case f.Action == "redact" && d == api.Observe:
			d = api.Redact
		}
	}
	const keep = 100
	n := len(fs)
	return api.Event{Source: src, Category: "dlp", Action: action, Decision: d,
		Evidence: map[string]any{"findings": fs[:min(n, keep)], "count": n}}
}

// temporaryCredentials returns granted credentials as worker variables.
func (s *session) temporaryCredentials() (map[string]string, error) {
	out := map[string]string{}
	s.held = nil
	for _, name := range s.eff.Credentials {
		op := s.operation(api.OpCredential, name)
		g, err := s.store.Check(op, time.Now())
		if err != nil {
			continue // not granted
		}
		if s.eff.Environment != "preproduction" && s.eff.Environment != "laboratory" {
			return nil, fmt.Errorf("credential %s: only pre-production runs may hold credentials", name)
		}
		c, ok := s.h.Config.Credentials[name]
		v := os.Getenv(c.From)
		if !ok || c.As == "" || v == "" {
			return nil, fmt.Errorf("credential %s was approved but is not configured or not set", name)
		}
		out[c.As] = v
		if !slices.Contains(s.exact, v) {
			s.exact = append(s.exact, v)
		}
		s.held = append(s.held, op)
		s.heldCredential = true
		s.event(api.Event{Category: "approval", Action: "credential_granted", Decision: api.Allow,
			Evidence: map[string]any{"id": g.ID, "op": api.OpCredential, "target": name, "visible_to_agent": true}})
	}
	return out, nil
}

// launch asks the adapter how to start the agent, and hands it the change of
// earlier agents as a read-only patch.
func (s *session) launch() (*adapters.Launch, error) {
	const name = "previous.patch"
	r := adapters.Request{Task: s.spec.Task, Model: s.spec.Model, SessionID: s.id, Interactive: s.spec.Interactive,
		WorkerToken: s.token, Subscription: s.h.Subscription(s.ad.Provider()), Policy: s.eff}
	l, err := s.ad.Launch(r)
	if err != nil || len(s.handover) == 0 {
		return l, err
	}
	dir := l.ManagedDir
	if dir == "" {
		dir = "/etc/stairgate"
	}
	r.Task += "\n\nAnother agent's change is already applied to this workspace. It is also in " + dir + "/" + name + " as a patch."
	if l, err = s.ad.Launch(r); err != nil {
		return nil, err
	}
	if l.Managed == nil {
		l.Managed = map[string][]byte{}
	}
	l.ManagedDir, l.Managed[name] = dir, s.handover
	return l, nil
}

// attempt runs one worker from provisioning to teardown.
func (s *session) attempt(ctx context.Context, image string) (err error) {
	creds, err := s.temporaryCredentials()
	if err != nil {
		return fail(SetupFailed, "%w", err)
	}
	if len(creds) > 0 { // evidence must scrub what the worker can now see
		d := s.eff.DLP
		d.Canaries = append(append([]string(nil), d.Canaries...), s.canaries...)
		if s.scan, err = dlp.New(d, s.exact); err != nil {
			return fail(SetupFailed, "%w", err)
		}
		s.log.SetScrub(s.scan.Scrub)
	}
	launch, err := s.launch()
	if err != nil {
		return fail(SetupFailed, "%w", err)
	}
	for k, v := range creds {
		launch.Env[k] = v
	}
	launch.Env["STAIRGATE_SESSION"], launch.Env["STAIRGATE_WORKLOAD"], launch.Env["STAIRGATE_AGENT"] = s.id, s.spec.Workload, s.spec.Name
	imageEnv, err := s.eng.ImageEnv(ctx, image)
	if err != nil {
		return fail(SetupFailed, "%w", s.cause(ctx, err))
	}
	env, dropped, err := credentials.WorkerEnv(s.eff, os.Environ(), imageEnv, launch.Env)
	if err != nil {
		return fail(SetupFailed, "environment: %w", err)
	}
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	s.event(api.Event{Category: "policy", Action: "environment", Decision: api.Allow, Evidence: map[string]any{"passed": sorted(names), "dropped": len(dropped)}})

	files := maps.Clone(s.decoys)
	maps.Copy(files, launch.Home)
	unit, err := s.eng.Provision(ctx, workers.Spec{Session: s.id, Workload: s.spec.Workload, Agent: s.spec.Name, Policy: s.eff, Image: image,
		Init: api.InitConfig{Argv: launch.Argv, Env: env, Dir: api.WorkspaceDir, Files: files}, TTY: s.spec.Interactive,
		Managed: launch.Managed, ManagedDir: launch.ManagedDir, LabNetwork: s.spec.LabNetwork})
	if err != nil {
		return fail(SetupFailed, "provision: %w", s.cause(ctx, err))
	}
	quarantine := false
	s.reports = 0
	defer func() {
		tctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		keep := false
		if quarantine || s.keep.Load() {
			keep = !s.quarantine(tctx, unit)
		}
		d, ev := api.Allow, map[string]any{}
		if keep { // an agent must not be able to destroy evidence by making it hard to export
			ev["workspace_kept"] = true
			s.update(func(st *State) { st.Kept = true })
			s.hooks.Log("the workspace could not be exported and stays on the engine: stairgate reconcile --discard %s removes it", s.id)
		}
		if terr := unit.Teardown(tctx, keep); terr != nil {
			d, ev["error"] = api.Failed, terr.Error()
			if err == nil {
				err = fail(EnforcementLost, "teardown: %w", terr)
			}
		}
		s.event(api.Event{Category: "lifecycle", Action: "teardown", Decision: d, Evidence: ev})
	}()

	w, r := unit.GatewayIO()
	link := linkGateway(w, r)
	defer link.Close()
	s.mu.Lock()
	s.unit, s.link = unit, link
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.unit, s.link = nil, nil; s.mu.Unlock() }()

	provider := s.h.provider(s.ad.Provider())
	cfg := &api.GatewayConfig{Policy: s.remaining(), Upstream: provider.Upstream, Credential: s.secret, Account: s.account,
		AuthScheme: provider.AuthScheme, WorkerToken: s.token, Prices: s.h.Config.Prices, Exact: s.exact}
	if s.spec.LabUpstream != "" {
		cfg.Upstream, cfg.Laboratory = s.spec.LabUpstream, true
	}
	if s.ad.Provider() == adapters.OpenAI {
		cfg.API = api.APIOpenAI
		if cfg.AuthScheme != authChatGPT {
			cfg.AuthScheme = "bearer"
		}
		if cfg.Laboratory {
			cfg.Upstream += "/v1"
		}
	} else if cfg.AuthScheme == authSubscription {
		cfg.AuthScheme = "oauth"
	}
	if err := link.Send(api.Command{Type: api.CmdConfig, Config: cfg}); err != nil {
		return fail(EnforcementLost, "%w", err)
	}
	if err := link.waitReady(30 * time.Second); err != nil {
		return fail(EnforcementLost, "%w", s.cause(ctx, err))
	}
	s.resendGrants(link)

	f, err := os.Open(filepath.Join(s.tmp, "snapshot.tar"))
	if err != nil {
		return fail(SetupFailed, "%w", err)
	}
	err = unit.Import(ctx, f)
	f.Close()
	if err != nil {
		return fail(SetupFailed, "import workspace: %w", s.cause(ctx, err))
	}

	var stdin io.Reader
	var stdout, stderr io.Writer
	if s.spec.Interactive {
		stdin, stdout, stderr = os.Stdin, os.Stdout, os.Stderr
	} else {
		out, oerr := s.outputWriter()
		if oerr != nil {
			return fail(SetupFailed, "%w", oerr)
		}
		defer out.Close()
		stdout, stderr = out, out
	}
	workerID, err := unit.StartWorker(ctx, stdin, stdout, stderr)
	if err != nil {
		return fail(SetupFailed, "start worker: %w", s.cause(ctx, err))
	}
	exited := make(chan workerExit, 1)
	go func() { c, oom, err := unit.Wait(); exited <- workerExit{c, oom, err} }()

	var obs *observer
	if s.eff.ProcessMonitor != "off" {
		obs, err = startObserver(context.Background(), s.eng, s.observerImage, workerID, map[string]string{"owner": s.h.ID, "session": s.id,
			"agent": s.spec.Name, "workload": s.spec.Workload, "role": "observer"}, s.events)
		if err == nil {
			err = obs.waitAttached(ctx, 45*time.Second)
		}
		if err != nil {
			if obs != nil {
				obs.finish()
				obs = nil
			}
			required := s.eff.ProcessMonitor == "required"
			d := api.Observe
			if required {
				d = api.Failed
			}
			s.event(api.Event{Category: "process", Action: "observer_unavailable", Decision: d,
				Evidence: map[string]any{"observer": "missing", "error": err.Error(), "required": required}})
			if required {
				s.killWorker(unit, exited)
				return fail(EnforcementLost, "the policy requires process monitoring: %w", s.cause(ctx, err))
			}
			err = nil
		} else {
			s.event(api.Event{Category: "process", Action: "observer_attached", Decision: api.Allow, Evidence: map[string]any{"observer": "attached", "image": s.observerImage}})
		}
	}
	if s.networkOff {
		err = link.Send(api.Command{Type: api.CmdNetworkOff})
	}
	if err = errors.Join(err, link.Send(api.Command{Type: api.CmdRelease})); err != nil {
		s.killWorker(unit, exited)
		return fail(EnforcementLost, "%w", err)
	}
	s.update(func(st *State) { st.Phase = Running })
	s.event(api.Event{Category: "lifecycle", Action: "agent_started", Decision: api.Allow, Evidence: map[string]any{"image": image}})

	end := s.supervise(ctx, unit, link, obs, exited)
	var last []api.Event
	complete := link.Finish(30*time.Second, func(m api.Message) {
		switch {
		case m.Type == api.MsgUsage:
			s.message(link, m)
		case m.Type == api.MsgEvent && m.Event != nil:
			e := *m.Event
			e.Source = api.SourceGateway
			last = append(last, e)
		}
	})
	if len(last) > 0 {
		s.events(last)
	}
	for _, e := range last {
		if isCanary(e) { // outranks however else the attempt ended
			end = ending{code: end.code, outcome: Terminated, err: errCanary, quarantine: true}
		}
	}
	if !complete && end.outcome != EnforcementLost {
		// Without the final totals a retry could be given a budget twice.
		s.event(api.Event{Category: "network", Action: "gateway_records_lost", Decision: api.Failed})
		end = ending{code: end.code, outcome: EnforcementLost, err: errors.New("the gateway's final records did not arrive"), quarantine: end.quarantine}
	}
	quarantine = end.quarantine

	if st, serr := unit.Stats(context.WithoutCancel(ctx)); serr == nil && *st != (workers.Stats{}) {
		s.update(func(x *State) { x.Stats = mergeStats(x.Stats, st) })
	}
	if obs != nil && !obs.finish() {
		required := s.eff.ProcessMonitor == "required"
		d := api.Observe
		if required {
			d = api.Failed
			end = ending{code: end.code, outcome: EnforcementLost, err: errors.New("process monitoring was cut short and the policy requires it"), quarantine: end.quarantine}
		}
		s.event(api.Event{Category: "process", Action: "observer_incomplete", Decision: d, Evidence: map[string]any{"observer": "exited", "required": required}})
	}
	quarantine = end.quarantine
	fin := s.snapshotState()
	ev := map[string]any{"usage": fin.Usage, "exit_code": end.code}
	if fin.Stats != nil {
		ev["cpu_seconds"], ev["memory_peak"], ev["pids"], ev["workspace_used"] = fin.Stats.CPUSeconds, fin.Stats.MemoryPeak, fin.Stats.PIDs, fin.Stats.WorkspaceUsed
	}
	s.event(api.Event{Category: "resource", Action: "usage", Decision: api.Observe, Evidence: ev})
	d := api.Allow
	if end.err != nil {
		d = api.Observe
	}
	s.event(api.Event{Category: "lifecycle", Action: "agent_ended", Decision: d,
		Evidence: map[string]any{"exit_code": end.code, "outcome": end.outcome, "reason": errText(end.err),
			"unexpected": end.outcome == EnforcementLost || end.outcome == TaskFailed}})

	// The work of a stopped or failed agent is still collected for review.
	// The deadline does not apply to it, but an operator's kill does.
	ectx, cancel := context.WithTimeout(s.killed, 3*time.Minute)
	defer cancel()
	if cerr := s.collect(ectx, unit); cerr != nil {
		quarantine = true
		if end.err == nil {
			return fail(EnforcementLost, "collect results: %w", cerr)
		}
	}
	if end.err != nil {
		return &fault{end.outcome, end.err}
	}
	return s.runChecks(ectx, unit)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// cause prefers the reason a context ended over the error it provoked.
func (s *session) cause(ctx context.Context, err error) error {
	if c := context.Cause(ctx); c != nil {
		if errors.Is(c, errDeadline) {
			return &fault{LimitReached, c}
		}
		return &fault{Terminated, errors.New("interrupted")}
	}
	return err
}

func mergeStats(a, b *workers.Stats) *workers.Stats {
	if a == nil {
		return b
	}
	return &workers.Stats{CPUSeconds: max(a.CPUSeconds, b.CPUSeconds), MemoryPeak: max(a.MemoryPeak, b.MemoryPeak),
		PIDs: max(a.PIDs, b.PIDs), WorkspaceUsed: max(a.WorkspaceUsed, b.WorkspaceUsed)}
}

// collect exports the workspace as a patch against the snapshot.
func (s *session) collect(ctx context.Context, unit *workers.Unit) error {
	after := filepath.Join(s.tmp, "after")
	if err := os.RemoveAll(after); err != nil {
		return err
	}
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(unit.Export(ctx, pw)) }()
	err := filesystem.Extract(pr, after, 2*s.eff.Limits.WorkspaceBytes+1<<20)
	pr.CloseWithError(err)
	if err != nil {
		s.event(api.Event{Category: "workspace", Action: "export", Decision: api.Failed, Evidence: map[string]any{"error": err.Error()}})
		return err
	}
	patch, changes, ignored, err := filesystem.Diff(ctx, s.base, after)
	if err != nil {
		s.event(api.Event{Category: "workspace", Action: "export", Decision: api.Failed, Evidence: map[string]any{"error": err.Error()}})
		return err
	}
	res := s.scan.Scan("patch", patch)
	digest := "sha256:" + hexSum(patch)
	for i := range changes { // names are the agent's choice and are kept outside the patch too
		changes[i].Path = string(s.scan.Scrub([]byte(changes[i].Path)))
	}
	if err := writeAtomic(filepath.Join(s.h.ResultDir(s.id), "changes.patch"), patch); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(s.h.ResultDir(s.id), "changes.json"), changes); err != nil {
		return err
	}
	var es []api.Event
	var deferred []string
	for _, c := range changes {
		if c.Deferred {
			deferred = append(deferred, c.Path)
		}
		es = append(es, api.Event{Category: "workspace", Action: c.Kind, Decision: api.Observe,
			Evidence: map[string]any{"path": c.Path, "op": c.Kind, "deferred_execution": c.Deferred}})
	}
	if len(res.Findings) > 0 {
		es = append(es, dlpEvent("patch", res.Findings, api.SourceController))
	}
	skipped := unit.Skipped()
	if len(skipped) > 0 { // apart from the digest, which must never be crowded out
		sample := make([]string, 0, 20)
		for _, p := range skipped[:min(len(skipped), 20)] {
			sample = append(sample, p[:min(len(p), 200)])
		}
		es = append(es, api.Event{Category: "workspace", Action: "not_exported", Decision: api.Observe,
			Evidence: map[string]any{"count": len(skipped), "at_least": len(skipped) >= 1000, "sample": sample}})
	}
	es = append(es, api.Event{Category: "workspace", Action: "export", Decision: api.Allow,
		Evidence: map[string]any{"changes": len(changes), "ignored": ignored, "bytes": len(patch), "digest": digest, "deferred": len(deferred), "blocked": res.Blocked, "skipped": len(skipped)}})
	s.events(es)
	s.update(func(st *State) {
		st.Changes, st.Patch, st.Deferred, st.Blocked = len(changes), digest, deferred, res.Blocked
	})
	return nil
}

func hexSum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// runChecks decides success independently of what the agent claims.
func (s *session) runChecks(ctx context.Context, unit *workers.Unit) error {
	var results []CheckResult
	failed := 0
	for _, argv := range s.spec.Completion {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		out := &tail{max: 8 << 10}
		code, err := unit.RunCheck(cctx, argv, out)
		cancel()
		if err != nil {
			s.event(api.Event{Category: "lifecycle", Action: "completion_check", Decision: api.Failed, Evidence: map[string]any{"argv": argv, "error": err.Error()}})
			return fail(TaskFailed, "completion check could not run: %w", err)
		}
		d := api.Allow
		if code != 0 {
			d = api.Deny
			failed++
		}
		results = append(results, CheckResult{argv, code})
		s.event(api.Event{Category: "lifecycle", Action: "completion_check", Decision: d,
			Evidence: map[string]any{"argv": argv, "exit_code": code, "output_tail": string(s.scan.Scrub(out.b))}})
	}
	s.update(func(st *State) { st.Checks = results })
	if failed > 0 {
		return fail(TaskFailed, "%d of %d completion checks failed", failed, len(results))
	}
	return nil
}

type tail struct {
	b   []byte
	max int
}

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

// quarantine keeps the raw workspace for investigation. It may contain
// hostile or sensitive content, so it stays a closed archive outside evidence.
func (s *session) quarantine(ctx context.Context, unit *workers.Unit) (saved bool) {
	p := filepath.Join(s.h.ResultDir(s.id), "quarantine.tar")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err == nil {
		err = errors.Join(unit.Export(ctx, f), f.Close())
	}
	d, ev := api.Allow, map[string]any{"archive": p}
	if err != nil {
		d, ev["error"] = api.Failed, err.Error()
	}
	s.event(api.Event{Category: "workspace", Action: "quarantine", Decision: d, Evidence: ev})
	return err == nil
}

func (s *session) finish(err error) {
	outcome, reason := Succeeded, ""
	if err != nil {
		outcome, reason = SetupFailed, err.Error()
		var f *fault
		for e := err; errors.As(e, &f); e = f.err { // the innermost fault is the root cause
			outcome = f.outcome
		}
	}
	reason = string(s.scan.Scrub([]byte(reason)))
	s.mu.Lock()
	s.st.Phase, s.st.Outcome, s.st.Reason, s.st.Ended = Done, outcome, reason, time.Now().UTC()
	clear(s.pending)
	s.mu.Unlock()
	d := api.Allow
	if outcome != Succeeded {
		d = api.Observe
	}
	if outcome == EnforcementLost {
		d = api.Failed
	}
	st := s.snapshotState()
	s.event(api.Event{Category: "lifecycle", Action: "session_ended", Decision: d,
		Evidence: map[string]any{"outcome": outcome, "reason": reason, "usage": st.Usage, "attempts": st.Attempt}})
	if cerr := s.log.Close(); cerr != nil {
		s.update(func(st *State) {
			st.Outcome, st.Reason = EnforcementLost, "evidence could not be sealed: "+cerr.Error()
		})
	}
	s.save()
}

// outputWriter stores scrubbed agent output, line by line, and lets the
// adapter read it for display. It is self-reported and is not evidence.
func (s *session) outputWriter() (*lineWriter, error) {
	f, err := os.OpenFile(filepath.Join(s.h.ResultDir(s.id), "output.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &lineWriter{f: f, room: 256 << 20, line: func(b []byte) []byte {
		if r := s.ad.Output(b); r != nil && r.AgentSession != "" && s.reports < 20 {
			s.reports++
			ev, _ := json.Marshal(r)
			s.event(api.Event{Source: api.SourceAgent, Category: "agent", Action: "report", Decision: api.Observe, Evidence: map[string]any{"report": string(ev)}})
		}
		b = s.scan.Scrub(b)
		if s.hooks.Output != nil {
			io.WriteString(s.hooks.Output, api.Printable(string(b))+"\n")
		}
		return b
	}}, nil
}

// lineWriter splits on newlines so that a secret is never cut in half before
// scrubbing. A line longer than the cap is omitted for the same reason.
type lineWriter struct {
	mu   sync.Mutex
	f    *os.File
	buf  []byte
	skip bool // inside an overlong line
	room int
	line func([]byte) []byte
}

const maxLine = 8 << 20

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		part := p
		if i >= 0 {
			part = p[:i]
		}
		if !w.skip && len(w.buf)+len(part) > maxLine {
			w.skip, w.buf = true, nil
		}
		if !w.skip {
			w.buf = append(w.buf, part...)
		}
		if i < 0 {
			break
		}
		if w.skip {
			w.buf = append(w.buf, "[StairGate: overlong line omitted]"...)
		}
		w.emit(w.buf)
		w.buf, w.skip = w.buf[:0], false
		p = p[i+1:]
	}
	return n, nil
}

func (w *lineWriter) emit(b []byte) {
	b = w.line(b)
	if w.room -= len(b) + 1; w.room > 0 {
		w.f.Write(append(b, '\n'))
	}
}

func (w *lineWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		w.emit(w.buf)
		w.buf = nil
	}
	return w.f.Close()
}
