package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"stairgate/internal/adapters"
	"stairgate/internal/adapters/omp"
	"stairgate/internal/api"
	"stairgate/internal/controller"
	"stairgate/internal/evidence"
	"stairgate/internal/policy"
)

func cmdInit(a *app, args []string) error {
	if len(args) > 0 {
		return usageErr("init takes no arguments")
	}
	dir, err := controller.Dir()
	if err != nil {
		return err
	}
	created, err := controller.Init(dir)
	if err != nil {
		return err
	}
	h, err := a.open()
	if err != nil {
		return err
	}
	if _, err := evidence.LoadOrCreateKey(h.KeyPath()); err != nil {
		return err
	}
	return a.print(map[string]any{"home": dir, "created": created}, func(w io.Writer) {
		fmt.Fprintf(w, "state directory %s is ready (%d files created)\n", dir, len(created))
		fmt.Fprintln(w, "next: stairgate engine start, then stairgate doctor")
	})
}

type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Needed bool   `json:"needed"`
	Detail string `json:"detail"`
}

func cmdDoctor(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	var cs []check
	add := func(name string, needed bool, detail string, err error) {
		if err != nil {
			detail = err.Error()
		}
		cs = append(cs, check{name, err == nil, needed, detail})
	}
	for _, t := range []string{"docker", "git"} {
		p, err := exec.LookPath(t)
		add(t, true, p, err)
	}
	p, err := exec.LookPath("colima")
	add("colima", h.Config.Engine.Host == "", p, err)
	_, _, err = h.Policy(controller.PolicyRequest{})
	add("global policy", true, "valid", err)
	_, err = evidence.LoadOrCreateKey(h.KeyPath())
	add("evidence key", true, h.KeyPath(), err)
	// One provider is enough: which one a run needs depends on its agent.
	_, _, aerr := h.ProviderCredential(a.ctx, adapters.Anthropic, time.Now())
	_, _, oerr := h.ProviderCredential(a.ctx, adapters.OpenAI, time.Now())
	add("Anthropic credential", oerr != nil, h.Config.Provider.AuthScheme+", present (value not shown)", aerr)
	add("OpenAI credential", aerr != nil, h.Config.OpenAI.AuthScheme+", present (value not shown)", oerr)
	ctx, cancel := context.WithTimeout(a.ctx, 60*time.Second)
	defer cancel()
	if e, err := h.Engine(ctx); err != nil {
		add("engine", true, "", err)
	} else if i, err := e.Info(ctx); err != nil {
		add("engine", true, "", err)
	} else {
		add("engine", true, fmt.Sprintf("Docker %s, kernel %s, %s, %d CPUs, %d GiB", i.Version, i.Kernel, i.Arch, i.CPUs, i.Memory>>30), nil)
		skew := time.Since(i.Time)
		var err error
		if skew.Abs() > 5*time.Second {
			err = fmt.Errorf("engine clock differs by %s", skew.Round(time.Millisecond))
		}
		add("clock", false, "skew "+skew.Round(time.Millisecond).String(), err)
		add("engine disk", false, fmt.Sprintf("%d GB free", i.FreeDisk/1e9), nil)
	}
	st, err := h.Approvals()
	if err == nil {
		var ap int
		if l, e := st.Approvers(); e == nil {
			ap = len(l)
		}
		if ap == 0 {
			err = errors.New("none registered: nothing can be approved (stairgate approvers add NAME)")
		}
		add("approvers", false, fmt.Sprint(ap), err)
	}
	orphans := 0
	if all, err := h.Sessions(); err == nil {
		for _, s := range all {
			if s.Phase != controller.Done && !s.Live {
				orphans++
			}
		}
	}
	err = nil
	if orphans > 0 {
		err = fmt.Errorf("%d interrupted sessions: run stairgate reconcile", orphans)
	}
	add("sessions", false, "no interrupted sessions", err)

	bad := 0
	for _, c := range cs {
		if c.Needed && !c.OK {
			bad++
		}
	}
	if err := a.print(cs, func(w io.Writer) {
		for _, c := range cs {
			m := "ok"
			if !c.OK && c.Needed {
				m = "FAIL"
			} else if !c.OK {
				m = "warn"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", m, c.Name, c.Detail)
		}
	}); err != nil {
		return err
	}
	if bad > 0 {
		return withCode(exitFailure, "%d required checks failed", bad)
	}
	return nil
}

func cmdEngine(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	v, err := one(args, "action: start or stop")
	if err != nil {
		return err
	}
	switch v {
	case "start":
		return h.StartEngine(a.ctx, os.Stderr)
	case "stop":
		return h.StopEngine(a.ctx, os.Stderr)
	}
	return usageErr("engine: expected start or stop")
}

func cmdRegister(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("register", flag.ContinueOnError)
	profile := f.String("profile", "", "default profile for the repository")
	runtime := f.String("runtime", "", "default agent runtime for the repository")
	base := f.String("base", "", "worker base image holding the project's toolchain")
	plan := f.Bool("allow-subscription", false, "let this runtime use your subscription (see docs/guide.md)")
	provider := f.String("provider", "", "model provider of the runtime: anthropic (default) or openai")
	pos, rest, err := parse(f, args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 1 && pos[0] == "list":
		return a.print(h.Registry, func(w io.Writer) {
			for _, k := range sortedKeys(h.Registry.Repositories) {
				r := h.Registry.Repositories[k]
				fmt.Fprintf(w, "repo\t%s\t%s\t%s\n", k, r.Path, r.Profile)
			}
			for _, k := range sortedKeys(h.Registry.Runtimes) {
				fmt.Fprintf(w, "runtime\t%s\t%s\n", k, strings.Join(h.Registry.Runtimes[k].Argv, " "))
			}
		})
	case len(pos) == 3 && pos[0] == "repo":
		p, _, err := h.ResolveRepo(pos[2])
		if err != nil {
			return err
		}
		if h.Registry.Repositories == nil {
			h.Registry.Repositories = map[string]controller.Repository{}
		}
		h.Registry.Repositories[pos[1]] = controller.Repository{Path: p, Profile: *profile, Runtime: *runtime, Base: *base}
		if _, _, err := h.Policy(controller.PolicyRequest{Profile: *profile, Repo: p}); err != nil {
			return withCode(exitDenied, "%w", err)
		}
		return h.SaveRegistry()
	case len(pos) == 2 && pos[0] == "runtime":
		c := &adapters.Command{ID: pos[1], Argv: rest, ModelProvider: *provider}
		if pos[1] == "omp" && len(rest) == 0 {
			c = omp.Runtime()
		}
		c.Base, c.AllowSubscription = *base, *plan
		if err := h.AddRuntime(c); err != nil {
			return err
		}
		if *plan {
			a.logf("%s may use your subscription. Providers intend plan sign-in for their own applications: requests may be refused, and your account may be affected", c.ID)
		}
		return nil
	}
	return usageErr("usage: register repo NAME PATH [--profile P] [--runtime R] [--base IMAGE] | register runtime NAME [--base IMAGE] [--provider anthropic|openai] [--allow-subscription] -- ARGV with {task} | register runtime omp [--base IMAGE] [--allow-subscription] | register list")
}

func cmdLogin(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("login", flag.ContinueOnError)
	device := f.Bool("device-auth", false, "sign in with a code on another device")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) == 1 && pos[0] == "claude" && !*device {
		return loginClaude(a, h)
	}
	if len(pos) != 1 || pos[0] != "chatgpt" {
		return usageErr("usage: login claude | login chatgpt [--device-auth]")
	}
	return h.Login(a.ctx, *device)
}

func cmdLogout(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "claude" {
		if err := h.LogoutClaude(); err != nil {
			return err
		}
		a.logf("forgotten here. The token stays valid at Anthropic until it expires or you revoke it in your Claude account")
		return nil
	}
	if len(args) != 1 || args[0] != "chatgpt" {
		return usageErr("usage: logout claude|chatgpt")
	}
	return h.Logout(a.ctx)
}

func policyFlags(f *flag.FlagSet) (*controller.PolicyRequest, *string) {
	r := &controller.PolicyRequest{}
	f.StringVar(&r.Profile, "profile", "", "profile name")
	f.StringVar(&r.Workstream, "workstream", "", "workstream policy file")
	f.StringVar(&r.Agent, "agent-policy", "", "per-agent policy file")
	repo := f.String("repo", "", "repository name or path")
	return r, repo
}

func cmdPolicy(a *app, args []string) error {
	if len(args) == 0 {
		return usageErr("policy: expected validate, explain, simulate or suggest")
	}
	h, err := a.open()
	if err != nil {
		return err
	}
	sub := args[0]
	f := flag.NewFlagSet("policy "+sub, flag.ContinueOnError)
	req, repo := policyFlags(f)
	op := f.String("op", "egress", "operation: egress, file, credential, budget or apply")
	pos, _, err := parse(f, args[1:])
	if err != nil {
		return err
	}
	if sub == "validate" && len(pos) > 0 {
		type res struct {
			File  string `json:"file"`
			Kind  string `json:"kind,omitempty"`
			Error string `json:"error,omitempty"`
		}
		var out []res
		bad := 0
		for _, p := range pos {
			d, err := policy.Load(p)
			if err != nil {
				out, bad = append(out, res{File: p, Error: err.Error()}), bad+1
				continue
			}
			out = append(out, res{File: p, Kind: d.Kind})
		}
		if err := a.print(out, func(w io.Writer) {
			for _, r := range out {
				fmt.Fprintf(w, "%s\t%s%s\n", r.File, r.Kind, r.Error)
			}
		}); err != nil {
			return err
		}
		if bad > 0 {
			return withCode(exitDenied, "%d of %d policies are invalid", bad, len(pos))
		}
		return nil
	}
	if sub == "suggest" {
		return policySuggest(a, h, pos)
	}
	if *repo != "" {
		p, reg, err := h.ResolveRepo(*repo)
		if err != nil {
			return err
		}
		req.Repo = p
		if req.Profile == "" {
			req.Profile = reg.Profile
		}
	}
	eff, steps, err := h.Policy(*req)
	if err != nil {
		return withCode(exitDenied, "%w", err)
	}
	switch sub {
	case "validate":
		return a.print(map[string]any{"valid": true, "id": eff.ID, "layers": eff.Layers}, func(w io.Writer) {
			fmt.Fprintf(w, "valid: %s\n", eff.ID)
		})
	case "explain":
		return a.print(map[string]any{"effective": eff, "steps": steps}, func(w io.Writer) {
			fmt.Fprintf(w, "policy %s\n\nlayers, most trusted first:\n", eff.ID)
			for _, l := range eff.Layers {
				fmt.Fprintf(w, "  %s\t%s\t%s\n", l.Kind, l.Name, l.Source)
			}
			fmt.Fprintln(w, "\nFIELD\tLAYER\tBEFORE\tAFTER\tNOTE")
			for _, s := range steps {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", s.Field, s.Layer, short(s.Before, 40), short(s.After, 60), s.Note)
			}
		})
	case "simulate":
		if len(pos) == 0 {
			return usageErr("usage: policy simulate --op egress TARGET...")
		}
		type res struct {
			Target   string       `json:"target"`
			Decision api.Decision `json:"decision"`
			By       string       `json:"by"`
			Reason   string       `json:"reason"`
		}
		var out []res
		denied := 0
		for _, t := range pos {
			v := policy.Simulate(eff, api.Operation{Op: *op, Target: t, Environment: eff.Environment})
			out = append(out, res{t, v.Decision, v.By, v.Reason})
			if v.Decision != api.Allow {
				denied++
			}
		}
		if err := a.print(out, func(w io.Writer) {
			for _, r := range out {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.Decision, r.Target, r.By, r.Reason)
			}
		}); err != nil {
			return err
		}
		if denied > 0 {
			return withCode(exitDenied, "%d of %d operations are not allowed outright", denied, len(pos))
		}
		return nil
	}
	return usageErr("policy: expected validate, explain, simulate or suggest")
}

// policySuggest prints the rules that recorded denials would have needed. It
// only prints: a person decides, and edits the policy.
func policySuggest(a *app, h *controller.Home, pos []string) error {
	id, err := one(pos, "session")
	if err != nil {
		return err
	}
	if err := controller.ValidSession(id); err != nil {
		return err
	}
	evs, err := evidence.Read(h.EvidenceDir(id), evidence.Filter{Category: "network", Decision: api.Deny})
	if err != nil {
		return err
	}
	type dest struct {
		Host  string `json:"host"`
		Port  int    `json:"port"`
		Count int    `json:"count"`
	}
	m := map[string]*dest{}
	for _, e := range evs {
		host, _ := e.Evidence["host"].(string)
		port, _ := e.Evidence["port"].(float64)
		if host == "" || e.Source != api.SourceGateway {
			continue
		}
		k := api.JoinHostPort(host, int(port))
		if m[k] == nil {
			m[k] = &dest{Host: host, Port: int(port)}
		}
		m[k].Count++
	}
	var out []*dest
	for _, k := range sortedKeys(m) {
		out = append(out, m[k])
	}
	return a.print(out, func(w io.Writer) {
		if len(out) == 0 {
			fmt.Fprintln(w, "no refused destinations were recorded")
			return
		}
		fmt.Fprintln(w, "# Refused destinations. Review each one: an allowed destination can receive data.\n# Nothing has been changed.\nnetwork:\n  egress:")
		for _, d := range out {
			fmt.Fprintf(w, "    - {host: %q, ports: [%d], purpose: service}  # refused %d times\n", d.Host, d.Port, d.Count)
		}
	})
}

func cmdRun(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("run", flag.ContinueOnError)
	var s controller.AgentSpec
	f.StringVar(&s.Profile, "profile", "", "policy profile (default development)")
	f.StringVar(&s.Model, "model", "", "model ID")
	f.StringVar(&s.Name, "name", "agent-1", "agent name")
	f.StringVar(&s.Workstream, "workstream", "", "workstream policy file")
	f.StringVar(&s.AgentPolicy, "agent-policy", "", "per-agent policy file")
	repo := f.String("repo", ".", "repository name or path")
	workload := f.String("workload", "", "workload file")
	taskFile := f.String("task-file", "", "read the task from a file")
	lab := f.String("lab-upstream", "", "laboratory only: model endpoint")
	labNet := f.String("lab-network", "", "laboratory only: Docker network for the gateway")
	var checks multi
	f.Var(&checks, "check", "completion command run by StairGate afterwards, as a JSON array (repeatable)")
	pos, rest, err := parse(f, args)
	if err != nil {
		return err
	}
	if rec, err := h.Reconcile(a.ctx, operator()); err == nil && len(rec) > 0 {
		a.logf("cleaned up %d interrupted sessions", len(rec))
	}
	if *workload != "" {
		if len(pos)+len(rest) > 0 {
			return usageErr("run --workload takes no runtime or task")
		}
		w, err := controller.LoadWorkload(*workload)
		if err != nil {
			return usageErr("%w", err)
		}
		if s.Profile != "" {
			w.Profile = s.Profile
		}
		w.LabUpstream, w.LabNetwork = *lab, *labNet
		sts, err := h.RunWorkload(a.ctx, w, func(agent string) controller.Hooks {
			return controller.Hooks{Log: func(f string, v ...any) { a.logf("["+agent+"] "+f, v...) }}
		})
		// Agents that did run are shown even if others could not start.
		sts = slices.DeleteFunc(sts, func(st *controller.State) bool { return st == nil })
		if len(sts) > 0 {
			if perr := a.print(sts, func(w io.Writer) { statusTable(w, sts) }); perr != nil {
				return errors.Join(perr, err)
			}
		}
		for _, st := range sts {
			if oerr := outcomeError(st); oerr != nil {
				if err != nil {
					a.logf("%v", err)
				}
				return oerr
			}
		}
		return err
	}
	if s.Runtime, err = one(pos, "runtime, for example claude"); err != nil {
		return err
	}
	if s.Repo, s.RepoConfig, err = h.ResolveRepo(*repo); err != nil {
		return err
	}
	if s.Profile == "" {
		s.Profile = s.RepoConfig.Profile
	}
	s.Workload, s.LabUpstream, s.LabNetwork = api.NewID("w-"), *lab, *labNet
	s.Task = strings.Join(rest, " ")
	if *taskFile != "" {
		b, err := os.ReadFile(*taskFile)
		if err != nil {
			return err
		}
		s.Task = string(b)
	}
	for _, c := range checks {
		var argv []string
		if json.Unmarshal([]byte(c), &argv) != nil || len(argv) == 0 {
			return usageErr("--check needs a JSON array of strings, for example '[\"go\",\"test\",\"./...\"]'")
		}
		s.Completion = append(s.Completion, argv)
	}
	s.Interactive = s.Task == ""
	hooks := controller.Hooks{Log: a.logf}
	if s.Interactive {
		if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
			return usageErr("no task given and stdin is not a terminal: pass a task after --")
		}
	} else if !a.json {
		hooks.Output = os.Stdout
	}
	st, err := h.Run(a.ctx, s, hooks)
	if err != nil {
		return err
	}
	if a.json {
		if err := a.print(st, nil); err != nil {
			return err
		}
	} else {
		a.logf("session %s: %s, %d files changed", st.Session, st.Outcome, st.Changes)
		if st.Changes > 0 {
			a.logf("patch: %s", filepath.Join(h.ResultDir(st.Session), "changes.patch"))
		}
		if len(st.Deferred) > 0 {
			a.logf("review before use, these run later outside the sandbox: %q", st.Deferred)
		}
	}
	return outcomeError(st)
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, " ") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func statusTable(w io.Writer, sts []*controller.State) {
	fmt.Fprintln(w, "SESSION\tAGENT\tPROFILE\tPHASE\tOUTCOME\tATTEMPT\tTOKENS\tEST. COST\tDENIED\tCHANGES")
	for _, s := range sts {
		phase := string(s.Phase)
		if s.Phase != controller.Done && !s.Live {
			phase += " (controller lost)"
		}
		cost := fmt.Sprintf("$%.4f", s.Usage.EstimatedCostUSD)
		if !s.Usage.CostKnown && s.Usage.ModelRequests > 0 {
			cost = "unknown"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d/%d\t%d\t%s\t%d\t%d\n", s.Session, s.Agent, s.Profile, phase, s.Outcome,
			s.Attempt, s.Attempts, s.Usage.Tokens(), cost, s.Violations, s.Changes)
	}
}

func cmdStatus(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	if len(args) == 1 {
		st, err := h.Session(args[0])
		if err != nil {
			return err
		}
		return a.print(st, func(w io.Writer) {
			statusTable(w, []*controller.State{st})
			fmt.Fprintf(w, "\nworkload\t%s\nrepository\t%s\npolicy\t%s\ndeadline\t%s\nreason\t%s\npending approvals\t%s\n",
				st.Workload, st.Repository, st.Policy, st.Deadline.Local().Format(time.DateTime), st.Reason, strings.Join(st.Pending, " "))
		})
	}
	all, err := h.Sessions()
	if err != nil {
		return err
	}
	return a.print(all, func(w io.Writer) { statusTable(w, all) })
}

func cmdAgents(a *app, args []string) error {
	if len(args) != 1 || args[0] != "list" {
		return usageErr("usage: agents list")
	}
	h, err := a.open()
	if err != nil {
		return err
	}
	all, err := h.Sessions()
	if err != nil {
		return err
	}
	live := []*controller.State{}
	for _, s := range all {
		if s.Live {
			live = append(live, s)
		}
	}
	return a.print(live, func(w io.Writer) { statusTable(w, live) })
}

func cmdEvents(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("events", flag.ContinueOnError)
	var q evidence.Filter
	f.StringVar(&q.Category, "category", "", "only this category")
	dec := f.String("decision", "", "only this decision")
	src := f.String("source", "", "only this source")
	f.IntVar(&q.Limit, "limit", 0, "at most this many events")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	id, err := one(pos, "session")
	if err != nil {
		return err
	}
	if err := controller.ValidSession(id); err != nil {
		return err
	}
	q.Decision, q.Source = api.Decision(*dec), api.Source(*src)
	evs, err := evidence.Read(h.EvidenceDir(id), q)
	if err != nil {
		return err
	}
	return a.print(evs, func(w io.Writer) {
		for _, e := range evs {
			b, _ := json.Marshal(e.Evidence) // JSON escaping keeps control characters off the terminal
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.Time.Format("15:04:05.000"), e.Source, e.Decision, e.Category+"/"+e.Action, short(string(b), 160))
		}
	})
}

func cmdAudit(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("audit", flag.ContinueOnError)
	all := f.Bool("all", false, "every session")
	ids, _, err := parse(f, args)
	if err != nil {
		return err
	}
	if *all {
		des, err := os.ReadDir(h.EvidenceDir(""))
		if err != nil {
			return err
		}
		for _, d := range des {
			ids = append(ids, d.Name())
		}
		sts, err := h.Sessions()
		if err != nil {
			return err
		}
		for _, st := range sts { // a session whose evidence has vanished must be noticed
			if !slices.Contains(ids, st.Session) {
				ids = append(ids, st.Session)
			}
		}
	}
	if len(ids) == 0 {
		return usageErr("audit needs a session or --all")
	}
	type res struct {
		Session string                 `json:"session"`
		Result  *evidence.Verification `json:"result,omitempty"`
		Error   string                 `json:"error,omitempty"`
	}
	var out []res
	bad := 0
	for _, id := range ids {
		v, err := h.VerifyEvidence(id)
		r := res{Session: id, Result: v}
		if err != nil {
			r.Error = err.Error()
		}
		live := false
		if st, serr := h.Session(id); serr == nil {
			live = st.Live
		}
		// A log still being written has no final seal yet.
		if err != nil || !v.Valid && !(live && len(v.Problems) == 0) {
			bad++
		}
		out = append(out, r)
	}
	if err := a.print(out, func(w io.Writer) {
		for _, r := range out {
			if r.Error != "" {
				fmt.Fprintf(w, "%s\tERROR\t%s\n", r.Session, r.Error)
				continue
			}
			fmt.Fprintf(w, "%s\t%s\t%d events\t%s\n", r.Session, r.Result.Status, r.Result.Events, strings.Join(append(r.Result.Problems, r.Result.Warnings...), "; "))
		}
	}); err != nil {
		return err
	}
	if bad > 0 {
		return withCode(exitIntegrity, "%d of %d audit logs failed verification", bad, len(ids))
	}
	return nil
}

func cmdReport(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("report", flag.ContinueOnError)
	format := f.String("format", "markdown", "markdown or json")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	id, err := one(pos, "session")
	if err != nil {
		return err
	}
	if a.json {
		*format = "json"
	}
	v, err := h.VerifyEvidence(id)
	if err != nil {
		return err
	}
	evs, err := evidence.Read(h.EvidenceDir(id), evidence.Filter{})
	if err != nil {
		return err
	}
	if err := evidence.WriteReport(a.out, evidence.Summarise(evs), v, *format); err != nil {
		return err
	}
	if !v.Valid {
		return withCode(exitIntegrity, "the audit log failed verification")
	}
	return nil
}

func cmdExport(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	id, err := one(args, "session")
	if err != nil {
		return err
	}
	v, err := h.VerifyEvidence(id)
	if err != nil {
		return err
	}
	if !v.Valid {
		return withCode(exitIntegrity, "the audit log failed verification; nothing was exported")
	}
	evs, err := evidence.Read(h.EvidenceDir(id), evidence.Filter{})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(a.out)
	for _, e := range evs {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

func cmdApprovers(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	st, err := h.Approvals()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("approvers", flag.ContinueOnError)
	key := f.String("key", "", "private key file (default inside the state directory)")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 1 && pos[0] == "list":
		l, err := st.Approvers()
		if err != nil {
			return err
		}
		return a.print(l, func(w io.Writer) {
			for _, x := range l {
				fmt.Fprintf(w, "%s\t%x\n", x.Name, []byte(x.Key))
			}
		})
	case len(pos) == 2 && pos[0] == "add":
		p := approverKey(h, *key, pos[1])
		k, err := evidence.LoadOrCreateKey(p)
		if err != nil {
			return err
		}
		if err := st.AddApprover(pos[1], k.Public().(ed25519.PublicKey)); err != nil {
			return err
		}
		a.logf("key for %s: %s (keep it on a device the approver controls)", pos[1], p)
		return nil
	case len(pos) == 2 && pos[0] == "remove":
		return st.RemoveApprover(pos[1])
	}
	return usageErr("usage: approvers list | add NAME [--key FILE] | remove NAME")
}

func approverKey(h *controller.Home, flag, name string) string {
	if flag != "" {
		return flag
	}
	return filepath.Join(h.Dir, "keys", "approver-"+filepath.Base(name)+".key")
}

func cmdApprovals(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	st, err := h.Approvals()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("approvals", flag.ContinueOnError)
	req, repo := policyFlags(f)
	op := f.String("op", "file", "request: file or credential")
	target := f.String("target", "", "request: path or credential name")
	reason := f.String("reason", "", "request: why it is needed")
	agent := f.String("name", "agent-1", "request: agent name")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	switch sub, err := one(pos, "action: list or request"); {
	case err != nil:
		return err
	case sub == "list":
		l, err := st.List()
		if err != nil {
			return err
		}
		sort.SliceStable(l, func(i, j int) bool { return l[i].Created.After(l[j].Created) })
		return a.print(l, func(w io.Writer) {
			fmt.Fprintln(w, "REQUEST\tSTATUS\tAPPROVALS\tOPERATION\tTARGET\tSESSION\tREPOSITORY\tREASON (from the agent)")
			for _, r := range l {
				fmt.Fprintf(w, "%s\t%s\t%d/%d\t%s\t%s\t%s\t%s\t%q\n", r.ID, r.Status, len(r.Approvals), r.Rule.Tiers,
					r.Operation.Op, r.Operation.Target, r.Operation.Session, r.Operation.Repository, short(r.Reason, 80))
			}
		})
	case sub == "request":
		p, reg, err := h.ResolveRepo(*repo)
		if err != nil {
			return err
		}
		req.Repo = p
		if req.Profile == "" {
			req.Profile = reg.Profile
		}
		eff, _, err := h.Policy(*req)
		if err != nil {
			return withCode(exitDenied, "%w", err)
		}
		o := api.Operation{Op: api.OpCredential, Target: *target, Repository: p, Environment: eff.Environment, Agent: *agent, Policy: eff.ID}
		switch *op {
		case "file":
			if o, err = h.FileOperation(eff, p, *agent, *target); err != nil {
				return err
			}
		case "credential":
		default:
			return usageErr("only file and credential approvals can be opened before a run")
		}
		if v := policy.Simulate(eff, o); v.Decision != api.RequireApproval {
			return withCode(exitDenied, "%s: %s", v.Decision, v.Reason)
		}
		r, err := st.Request(o, eff.Approvals.Operations[o.Op], *reason)
		if err != nil {
			return err
		}
		return a.print(r, func(w io.Writer) { fmt.Fprintln(w, r.ID) })
	}
	return usageErr("usage: approvals list | request --op file|credential --target T --repo R [--profile P]")
}

func cmdApprove(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("approve", flag.ContinueOnError)
	as := f.String("as", "", "registered approver name")
	key := f.String("key", "", "private key file")
	pos, _, err := parse(f, args)
	if err != nil {
		return err
	}
	id, err := one(pos, "request")
	if err != nil {
		return err
	}
	if *as == "" {
		return usageErr("approve needs --as NAME")
	}
	st, err := h.Approvals()
	if err != nil {
		return err
	}
	k, err := loadApproverKey(approverKey(h, *key, *as))
	if err != nil {
		return err
	}
	r, err := st.Approve(id, *as, k, time.Now())
	if err != nil {
		return err
	}
	return a.print(r, func(w io.Writer) {
		fmt.Fprintf(w, "%s %s %s: %s, %d of %d approvals, until %s\n", r.ID, r.Operation.Op, r.Operation.Target, r.Status,
			len(r.Approvals), r.Rule.Tiers, r.Expires.Local().Format(time.DateTime))
	})
}

func decide(a *app, args []string, revoke bool) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	id, err := one(args, "request")
	if err != nil {
		return err
	}
	st, err := h.Approvals()
	if err != nil {
		return err
	}
	if revoke {
		return st.Revoke(id, operator())
	}
	return st.Deny(id, operator())
}

func cmdDeny(a *app, args []string) error   { return decide(a, args, false) }
func cmdRevoke(a *app, args []string) error { return decide(a, args, true) }

// targets resolves the sessions a control command is about.
func (a *app) targets(name string, args []string, all bool) (ids []string, quarantine bool, err error) {
	h, err := a.open()
	if err != nil {
		return nil, false, err
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	workload := f.String("workload", "", "every agent of this workload")
	every := false
	if all {
		f.BoolVar(&every, "all", false, "every workload")
		f.BoolVar(&quarantine, "quarantine", false, "keep the raw workspace for investigation")
	}
	ids, _, err = parse(f, args)
	if err != nil {
		return nil, false, err
	}
	if (len(ids) > 0) == (*workload != "" || every) {
		return nil, false, usageErr("name sessions, or use --workload%s", map[bool]string{true: " or --all"}[all])
	}
	if len(ids) > 0 {
		return ids, quarantine, nil
	}
	sts, err := h.Sessions()
	if err != nil {
		return nil, false, err
	}
	for _, s := range sts {
		if s.Phase != controller.Done && (every || s.Workload == *workload) {
			ids = append(ids, s.Session)
		}
	}
	if len(ids) == 0 && !every {
		return nil, false, fmt.Errorf("workload %s has no active sessions", *workload)
	}
	return ids, quarantine, nil
}

// each runs do for every session at once and reports all failures.
func (a *app) each(ids []string, do func(id string) error) error {
	type res struct {
		Session string `json:"session"`
		Error   string `json:"error,omitempty"`
	}
	out := make([]res, len(ids))
	done := make(chan struct{})
	for i, id := range ids {
		go func() {
			out[i].Session = id
			if err := do(id); err != nil {
				out[i].Error = err.Error()
			}
			done <- struct{}{}
		}()
	}
	for range ids {
		<-done
	}
	bad := 0
	for _, r := range out {
		if r.Error != "" {
			bad++
		}
	}
	if err := a.print(out, func(w io.Writer) {
		for _, r := range out {
			fmt.Fprintf(w, "%s\t%s\n", r.Session, map[bool]string{true: "ok"}[r.Error == ""]+r.Error)
		}
	}); err != nil {
		return err
	}
	if bad > 0 {
		return withCode(exitFailure, "%d of %d failed", bad, len(ids))
	}
	return nil
}

func cmdControl(op string) func(*app, []string) error {
	return func(a *app, args []string) error {
		ids, _, err := a.targets(op, args, false)
		if err != nil {
			return err
		}
		return a.each(ids, func(id string) error { return a.home.Control(id, op, operator(), false) })
	}
}

func cmdNetwork(a *app, args []string) error {
	if len(args) < 1 || args[0] != "on" && args[0] != "off" {
		return usageErr("usage: network off|on SESSION")
	}
	return cmdControl("network-"+args[0])(a, args[1:])
}

func cmdKill(a *app, args []string) error {
	ids, q, err := a.targets("kill", args, true)
	if err != nil {
		return err
	}
	kerr := a.each(ids, func(id string) error { return a.home.Kill(a.ctx, id, operator(), q) })
	for _, s := range args {
		if s == "--all" || s == "-all" { // also sweep containers no session accounts for
			_, err := a.home.Reconcile(a.ctx, operator())
			return errors.Join(kerr, err)
		}
	}
	return kerr
}

func cmdReconcile(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	discard := f.String("discard", "", "remove the kept workspace of this session")
	if _, _, err := parse(f, args); err != nil {
		return err
	}
	if *discard != "" {
		return h.Discard(a.ctx, *discard)
	}
	r, err := h.Reconcile(a.ctx, operator())
	if err != nil {
		return err
	}
	return a.print(r, func(w io.Writer) {
		for _, x := range r {
			fmt.Fprintf(w, "%s\t%s\n", x.Session, map[bool]string{true: "recovered"}[x.Error == ""]+x.Error)
		}
	})
}

func cmdPrune(a *app, args []string) error {
	h, err := a.open()
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("prune", flag.ContinueOnError)
	days := f.Int("older-than", h.Config.RetentionDays, "retention in days")
	if _, _, err := parse(f, args); err != nil {
		return err
	}
	if *days < 1 {
		return usageErr("retention must be at least one day")
	}
	r, err := evidence.Prune(h.EvidenceDir(""), time.Duration(*days)*24*time.Hour, time.Now())
	if err != nil {
		return err
	}
	for _, id := range r { // the results of a session live no longer than its record
		if err := h.RemoveResults(id); err != nil {
			return err
		}
	}
	return a.print(r, func(w io.Writer) { fmt.Fprintf(w, "removed %d sessions\n", len(r)) })
}
