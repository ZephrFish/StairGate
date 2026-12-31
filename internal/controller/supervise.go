package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/approvals"
	"stairgate/internal/policy"
	"stairgate/internal/workers"
)

type workerExit struct {
	code int
	oom  bool
	err  error
}

// ending says how one attempt ended. err is nil only for a clean agent exit.
type ending struct {
	code       int
	outcome    Outcome
	err        error
	quarantine bool
}

// killWorker returns only when no process of the worker remains, or records
// that this could not be confirmed.
func (s *session) killWorker(unit *workers.Unit, exited <-chan workerExit) (workerExit, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	start := time.Now()
	err := unit.KillWorker(ctx)
	d, ev := api.Allow, map[string]any{"duration_ms": time.Since(start).Milliseconds()}
	if err != nil {
		d, ev["error"] = api.Failed, err.Error()
	}
	s.event(api.Event{Category: "lifecycle", Action: "worker_killed", Decision: d, Evidence: ev})
	select {
	case e := <-exited:
		return e, err
	case <-ctx.Done():
		return workerExit{code: -1}, errors.Join(err, errors.New("the worker's end could not be confirmed"))
	}
}

// supervise is the session's single event loop while the agent runs. Every
// path out of it leaves the worker dead.
func (s *session) supervise(ctx context.Context, unit *workers.Unit, link *gatewayLink, obs *observer, exited <-chan workerExit) ending {
	kill := func(o Outcome, q bool, format string, args ...any) ending {
		link.Send(api.Command{Type: api.CmdNetworkOff}) // cut the network before anything that can take time
		e, err := s.killWorker(unit, exited)
		if err != nil {
			return ending{code: e.code, outcome: EnforcementLost, err: err, quarantine: q}
		}
		return ending{code: e.code, outcome: o, err: fmt.Errorf(format, args...), quarantine: q}
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	slow := time.NewTicker(100 * time.Millisecond) // the first sample early, for short runs
	defer slow.Stop()
	disk := time.NewTicker(time.Minute)
	defer disk.Stop()
	var waitUntil time.Time // end of the current approval pause
	var obsGone <-chan struct{}
	required := s.eff.ProcessMonitor == "required"
	if obs != nil {
		obsGone = obs.gone
	}
	gw := link.In
	limit := ""
	frozen := false // suspended by an operator; only an operator undoes that

	resume := func() error {
		if err := unit.Resume(ctx); err != nil {
			return err
		}
		s.update(func(st *State) { st.Phase = Running })
		s.event(api.Event{Category: "lifecycle", Action: "resumed", Decision: api.Allow})
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			err := s.cause(ctx, ctx.Err())
			var f *fault
			errors.As(err, &f)
			if errors.Is(err, errDeadline) {
				s.event(api.Event{Category: "resource", Action: "limit:duration", Decision: api.Deny,
					Evidence: map[string]any{"limit_seconds": s.eff.Limits.Duration.Seconds()}})
			}
			return kill(f.outcome, false, "%w", f.err)

		case <-s.evFailed:
			return kill(EnforcementLost, true, "evidence cannot be written: %w", s.evErr)

		case e := <-exited:
			switch {
			case e.err != nil:
				return ending{e.code, EnforcementLost, fmt.Errorf("worker: %w", e.err), true}
			case e.oom:
				s.event(api.Event{Category: "resource", Action: "limit:memory", Decision: api.Deny, Evidence: map[string]any{"limit": s.eff.Limits.MemoryBytes}})
				return ending{e.code, LimitReached, errors.New("memory limit reached"), false}
			case e.code == api.ExitGatewayLost || e.code == api.ExitNeverStarted:
				return ending{e.code, EnforcementLost, errors.New("the worker lost its gateway and stopped"), false}
			case limit != "":
				return ending{e.code, LimitReached, fmt.Errorf("%s limit reached", limit), false}
			case s.stillBlocked():
				return ending{e.code, ApprovalRequired, errors.New("the agent finished with approval requests still pending"), false}
			case e.code != 0:
				return ending{e.code, TaskFailed, fmt.Errorf("the agent exited with code %d", e.code), false}
			}
			return ending{}

		case m, ok := <-gw:
			if !ok {
				gw = nil
				// The worker's own init also stops on this; do not rely on it.
				return kill(EnforcementLost, false, "the gateway stopped unexpectedly")
			}
			if m.Type == api.MsgFatal {
				return kill(EnforcementLost, false, "gateway: %s", m.Error)
			}
			if m.Type == api.MsgHold {
				limit = m.Error
				s.event(api.Event{Source: api.SourceGateway, Category: "resource", Action: "limit:" + m.Error, Decision: api.Deny})
				if !s.canRaise(m.Error) {
					return kill(LimitReached, false, "%s limit reached", m.Error)
				}
			}
			if end := s.message(link, m); end != nil {
				return kill(end.outcome, end.quarantine, "%w", end.err)
			}
			if s.keyRejected {
				return kill(SetupFailed, false, "the model provider rejected the credential")
			}
			if waitUntil.IsZero() && s.mustWait() {
				if s.eff.Approvals.Unattended == "terminate" {
					return kill(ApprovalRequired, false, "an approval is required and the policy terminates unattended work")
				}
				if !frozen {
					if err := unit.Suspend(ctx); err != nil {
						// It may have failed only because the agent has just ended.
						select {
						case e := <-exited:
							again := make(chan workerExit, 1)
							again <- e
							exited = again
							continue
						case <-time.After(2 * time.Second):
							return kill(EnforcementLost, false, "cannot pause for approval: %w", err)
						}
					}
				}
				waitUntil = time.Now().Add(s.eff.Approvals.Timeout)
				s.update(func(st *State) { st.Phase = Waiting })
				s.event(api.Event{Category: "lifecycle", Action: "paused_for_approval", Decision: api.RequireApproval,
					Evidence: map[string]any{"until": waitUntil.UTC()}})
				s.hooks.Log("paused: approval required (stairgate approvals list)")
			}

		case <-obsGone:
			obsGone = nil
			// The observer also ends when the worker does; tell the two apart.
			select {
			case e := <-exited:
				ch := make(chan workerExit, 1)
				ch <- e
				exited = ch
			case <-time.After(5 * time.Second):
				d := api.Observe
				if required {
					d = api.Failed
				}
				s.event(api.Event{Category: "process", Action: "observer_lost", Decision: d, Evidence: map[string]any{"observer": "exited", "required": required}})
				if required {
					return kill(EnforcementLost, false, "process monitoring stopped and the policy requires it")
				}
			}

		case <-tick.C:
			granted, denied, err := s.pollApprovals(link)
			if err != nil {
				return kill(EnforcementLost, false, "%w", err)
			}
			if !s.stillHeld() {
				return kill(Terminated, false, "the approval of a credential held by the worker has ended")
			}
			if granted {
				limit = ""
			}
			if denied && limit != "" {
				return kill(LimitReached, false, "%s limit reached and no increase was approved", limit)
			}
			if !waitUntil.IsZero() {
				switch {
				case !s.mustWait():
					waitUntil = time.Time{}
					if frozen {
						s.update(func(st *State) { st.Phase = Suspended })
					} else if err := resume(); err != nil {
						return kill(EnforcementLost, false, "cannot resume: %w", err)
					}
				case time.Now().After(waitUntil):
					s.event(api.Event{Category: "approval", Action: "wait_expired", Decision: api.Deny})
					return kill(ApprovalRequired, false, "no approval was given in time")
				}
			}

		case <-slow.C:
			slow.Reset(time.Second)
			if st, err := unit.Stats(ctx); err == nil {
				s.update(func(x *State) { x.Stats = mergeStats(x.Stats, st) })
			}

		case <-disk.C:
			dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			info, err := s.eng.Info(dctx)
			cancel()
			if err != nil {
				return kill(EnforcementLost, false, "engine health check: %w", err)
			}
			if err := s.checkDisk(ctx, info.FreeDisk); err != nil {
				var f *fault
				errors.As(err, &f)
				return kill(f.outcome, false, "%w", f.err)
			}

		case c := <-s.control:
			switch c.Op {
			case "kill":
				s.event(api.Event{Category: "lifecycle", Action: "kill_requested", Decision: api.Allow, Evidence: map[string]any{"by": c.By, "quarantine": c.Quarantine}})
				end := kill(Terminated, c.Quarantine, "terminated by %s", c.By)
				if end.outcome == EnforcementLost {
					c.reply <- end.err
				} else {
					c.reply <- nil
				}
				return end
			case "suspend":
				err := unit.Suspend(ctx)
				if err == nil {
					frozen = true
					s.update(func(st *State) { st.Phase = Suspended })
					s.event(api.Event{Category: "lifecycle", Action: "suspended", Decision: api.Allow, Evidence: map[string]any{"by": c.By}})
				}
				c.reply <- err
			case "resume":
				if s.mustWait() {
					c.reply <- errors.New("an approval is pending: approve or deny it instead")
					break
				}
				frozen = false
				c.reply <- resume()
			case "network-off", "network-on":
				off := c.Op == "network-off"
				t := api.CmdNetworkOn
				if off {
					t = api.CmdNetworkOff
				}
				err := link.Send(api.Command{Type: t})
				if err == nil {
					s.networkOff = off
					s.update(func(st *State) { st.NetworkOff = off })
					s.event(api.Event{Category: "network", Action: strings.ReplaceAll(c.Op, "-", "_"), Decision: api.Allow, Evidence: map[string]any{"by": c.By}})
				}
				c.reply <- err
			case "revoke-credentials":
				// Anything already inside the worker is out of our hands, so a
				// worker that holds a temporary credential is stopped as well.
				s.revoked = true
				err := link.Send(api.Command{Type: api.CmdRevokeCreds})
				s.event(api.Event{Category: "lifecycle", Action: "credentials_revoked", Decision: api.Allow, Evidence: map[string]any{"by": c.By}})
				if len(s.held) > 0 {
					end := kill(Terminated, c.Quarantine, "credentials revoked by %s; revoke them at the issuer too", c.By)
					c.reply <- err
					return end
				}
				c.reply <- err
			default:
				c.reply <- fmt.Errorf("unknown control operation %q", c.Op)
			}
		}
	}
}

// stillBlocked reports whether requests remain undecided.
func (s *session) stillBlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending) > 0
}

// mustWait reports whether an unattended run has to stop for a person.
// Interactive runs carry on: the refusal stands and the person is present.
func (s *session) mustWait() bool { return !s.spec.Interactive && s.stillBlocked() }

func (s *session) canRaise(limit string) bool {
	_, ok := s.eff.Approvals.Operations[api.OpBudget]
	return ok && (limit == "tokens" || limit == "cost_usd")
}

// message handles one gateway message. A non-nil result ends the attempt.
func (s *session) message(link *gatewayLink, m api.Message) *ending {
	switch m.Type {
	case api.MsgUsage:
		if m.Usage != nil {
			s.mu.Lock()
			s.st.Usage = *m.Usage
			s.mu.Unlock()
		}
	case api.MsgEvent:
		if m.Event == nil {
			break
		}
		e := *m.Event
		e.Source = api.SourceGateway
		s.event(e)
		if e.Decision == api.Deny {
			s.notify(e)
		}
		if status, _ := e.Evidence["status"].(float64); e.Category == "model" && (status == 401 || status == 403) {
			s.keyRejected = true
		}
		if isCanary(e) {
			return &ending{outcome: Terminated, err: errCanary, quarantine: true}
		}
	case api.MsgRequest:
		return s.agentRequest(link, m)
	}
	return nil
}

var errCanary = errors.New("a decoy credential appeared in outbound traffic")

// isCanary trusts the gateway's own flag, which covers findings that did not
// fit in the event.
func isCanary(e api.Event) bool {
	hit, _ := e.Evidence["canary"].(bool)
	return hit
}

// stillHeld reports whether every credential in the worker is still approved.
func (s *session) stillHeld() bool {
	for _, op := range s.held {
		if _, err := s.store.Check(op, time.Now()); err != nil {
			return false
		}
	}
	return true
}

// notify queues a short refusal notice for the agent's next hook.
func (s *session) notify(e api.Event) {
	text := e.Category + " " + e.Action + " refused"
	if h, ok := e.Evidence["host"].(string); ok {
		text = fmt.Sprintf("connection to %s:%v refused", h, e.Evidence["port"])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.notices) < 10 {
		s.notices = append(s.notices, text)
	}
}

func (s *session) agentRequest(link *gatewayLink, m api.Message) *ending {
	reply := func(status int, body any) { link.Answer(m.ID, status, body) }
	bad := func(msg string) { reply(http.StatusBadRequest, map[string]string{"error": msg}) }
	switch m.Path {
	case "policy":
		reply(200, s.policySummary())
	case "status":
		st := s.snapshotState()
		reply(200, map[string]any{"phase": st.Phase, "attempt": st.Attempt, "attempts": st.Attempts, "deadline": st.Deadline,
			"seconds_left": int(time.Until(st.Deadline).Seconds()), "usage": st.Usage, "limits": st.Limits,
			"cost_is_estimate": true, "network_off": st.NetworkOff, "pending_requests": st.Pending})
	case "request":
		var r api.AgentRequest
		if json.Unmarshal(m.Body, &r) != nil {
			bad("malformed request")
			return nil
		}
		status, body := s.requestApproval(r)
		reply(status, body)
	case "completion", "blocker", "terminate":
		var r api.AgentReport
		if json.Unmarshal(m.Body, &r) != nil || len(r.Summary) > 4096 || len(r.Items) > 100 {
			bad("malformed report")
			return nil
		}
		summary := string(s.scan.Scrub([]byte(r.Summary)))
		items := make([]string, len(r.Items))
		for i, it := range r.Items {
			items[i] = string(s.scan.Scrub([]byte(it[:min(len(it), 1024)])))
		}
		s.event(api.Event{Source: api.SourceAgent, Category: "agent", Action: m.Path, Decision: api.Observe,
			Evidence: map[string]any{"summary": summary, "items": items}})
		s.update(func(st *State) {
			switch {
			case m.Path == "completion":
				st.Completion = summary
			case m.Path == "blocker" && len(st.Blockers) < 50:
				st.Blockers = append(st.Blockers, summary)
			}
		})
		reply(200, map[string]any{"recorded": true, "note": "self-reported; StairGate verifies results independently"})
		if m.Path == "terminate" {
			return &ending{outcome: Terminated, err: errors.New("terminated at the agent's request")}
		}
	case "hook":
		reply(200, s.hook(m.Body))
	default:
		reply(http.StatusNotFound, map[string]string{"error": "unknown endpoint"})
	}
	return nil
}

func (s *session) policySummary() map[string]any {
	withheld := make([]map[string]string, 0, len(s.withheld))
	for i, x := range s.withheld {
		if i == 200 {
			break
		}
		withheld = append(withheld, map[string]string{"path": x.Path, "category": x.Category})
	}
	ops := map[string]any{}
	for k, v := range s.eff.Approvals.Operations {
		ops[k] = map[string]any{"approvers": v.Tiers, "valid_for": v.TTL.String()}
	}
	return map[string]any{"profile": s.eff.Profile, "id": s.eff.ID, "environment": s.eff.Environment, "workspace": s.eff.Workspace,
		"egress": s.eff.Egress, "models": s.eff.Models, "limits": s.eff.Limits, "may_request": ops,
		"withheld_files": withheld, "withheld_total": len(s.withheld)}
}

// requestApproval turns an agent's request into a pending approval, if policy
// allows that kind of operation to be approved at all.
func (s *session) requestApproval(r api.AgentRequest) (int, any) {
	r.Reason = string(s.scan.Scrub([]byte(r.Reason[:min(len(r.Reason), 1024)])))
	target, err := normaliseTarget(r.Op, r.Target)
	if err != nil {
		return http.StatusBadRequest, map[string]string{"error": err.Error()}
	}
	op := s.operation(r.Op, target)
	if op.Op == api.OpEgress && s.h.reachesProvider(&api.Effective{}, []api.Grant{{Operation: op, Expires: time.Now().Add(time.Hour)}}) {
		return http.StatusBadRequest, map[string]string{"error": "the model provider is already available through the relay"}
	}
	v := policy.Simulate(s.eff, op)
	if op.Op == api.OpFile && v.Decision == api.RequireApproval { // policy first: a refusal reveals nothing about the file
		if op.State, err = fileState(s.spec.Repo, target); err != nil {
			return http.StatusBadRequest, map[string]string{"error": "no such file, or it is too large"}
		}
	}
	ev := api.Event{Source: api.SourceAgent, Category: "approval", Action: "request:" + op.Op, Decision: v.Decision,
		Evidence: map[string]any{"op": op.Op, "target": target, "reason": r.Reason, "by": v.By}}
	if v.Decision != api.RequireApproval {
		s.event(ev)
		return 200, map[string]any{"decision": v.Decision, "reason": v.Reason}
	}
	s.mu.Lock()
	n := len(s.pending)
	s.mu.Unlock()
	if n >= 20 {
		return http.StatusTooManyRequests, map[string]string{"error": "too many pending requests"}
	}
	req, err := s.store.Request(op, s.eff.Approvals.Operations[op.Op], r.Reason)
	if err != nil {
		ev.Decision = api.Failed
		s.event(ev)
		return http.StatusInternalServerError, map[string]string{"error": "the request could not be recorded"}
	}
	ev.Evidence["id"] = req.ID
	s.event(ev)
	s.mu.Lock()
	s.pending[req.ID] = op
	s.mu.Unlock()
	s.save()
	note := "a person must approve this"
	if op.Session == "" {
		note += "; it takes effect in the next run, not this one"
	}
	s.hooks.Log("approval %s requested: %s %q, reason given by the agent: %q", req.ID, op.Op, target, req.Reason)
	return 200, map[string]any{"decision": api.RequireApproval, "request": req.ID, "note": note}
}

// normaliseTarget gives each operation one canonical spelling, so that what a
// person approves is exactly what is enforced.
func normaliseTarget(op, t string) (string, error) {
	switch op {
	case api.OpEgress:
		host, p, err := net.SplitHostPort(t)
		port, perr := strconv.Atoi(p)
		if err != nil || perr != nil || port < 1 || port > 65535 || strconv.Itoa(port) != p {
			return "", errors.New("target must be host:port")
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if host == "" || len(host) > 253 || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" || net.ParseIP(host) != nil {
			return "", errors.New("target must be a DNS name, not an address or pattern")
		}
		return api.JoinHostPort(host, port), nil
	case api.OpFile:
		if t == "" || len(t) > 1024 || path.IsAbs(t) || path.Clean(t) != t || t == ".." || strings.HasPrefix(t, "../") || strings.ContainsAny(t, "\x00\n\r") {
			return "", errors.New("target must be a clean path relative to the workspace")
		}
		return t, nil
	case api.OpBudget:
		_, _, err := parseBudget(t)
		return t, err
	case api.OpCredential:
		if t == "" || len(t) > 64 {
			return "", errors.New("target must be a credential name")
		}
		return t, nil
	}
	return "", errors.New("op must be egress, file, credential or budget")
}

func parseBudget(t string) (tokens int64, cost float64, err error) {
	k, v, _ := strings.Cut(t, "=")
	switch k {
	case "tokens":
		tokens, err = strconv.ParseInt(v, 10, 64)
	case "cost_usd":
		cost, err = strconv.ParseFloat(v, 64)
	default:
		err = errors.New("unknown budget")
	}
	if err != nil || tokens < 0 || !(cost >= 0 && cost < 1e6) || tokens == 0 && cost == 0 {
		return 0, 0, errors.New("target must be tokens=N or cost_usd=N with a positive number")
	}
	return tokens, cost, nil
}

// pollApprovals applies decisions made by operators since the last tick.
// denied reports that a pending request was refused.
func (s *session) pollApprovals(link *gatewayLink) (granted, denied bool, err error) {
	now := time.Now()
	s.mu.Lock()
	pending := make(map[string]api.Operation, len(s.pending))
	for k, v := range s.pending {
		pending[k] = v
	}
	grants := make(map[string]api.Grant, len(s.grants))
	for k, v := range s.grants {
		grants[k] = v
	}
	s.mu.Unlock()

	for id, op := range pending {
		if g, err := s.store.Check(op, now); err == nil {
			s.mu.Lock()
			delete(s.pending, id)
			_, applied := s.grants[g.ID] // asking again for something granted adds nothing
			if op.Session != "" {
				s.grants[g.ID] = *g
			}
			if op.Op == api.OpBudget && !applied {
				t, c, _ := parseBudget(op.Target)
				s.bonus.tokens += t
				s.bonus.cost += c
			}
			s.notices = append(s.notices, op.Op+" "+op.Target+" was approved")
			s.mu.Unlock()
			if op.Session != "" {
				link.Send(api.Command{Type: api.CmdGrant, Grant: g})
			}
			granted = granted || op.Op == api.OpBudget
			s.event(api.Event{Category: "approval", Action: "granted", Decision: api.Allow,
				Evidence: map[string]any{"id": id, "op": op.Op, "target": op.Target, "expires": g.Expires}})
			s.save()
			continue
		}
		r, err := s.store.Get(id)
		if err == nil && !r.Closed() {
			continue
		}
		s.mu.Lock()
		delete(s.pending, id)
		s.notices = append(s.notices, op.Op+" "+op.Target+" was not approved")
		s.mu.Unlock()
		denied = true
		s.event(api.Event{Category: "approval", Action: "refused", Decision: api.Deny, Evidence: map[string]any{"id": id, "op": op.Op, "target": op.Target}})
		s.save()
	}
	for id, g := range grants {
		budget := g.Operation.Op == api.OpBudget
		if budget {
			// An applied increase outlives its expiry, but not a revocation.
			if r, err := s.store.Get(id); err == nil && (r.Status == approvals.Approved || r.Status == approvals.Expired) {
				continue
			}
		}
		if _, cerr := s.store.Check(g.Operation, now); cerr != nil {
			s.mu.Lock()
			delete(s.grants, id)
			if budget {
				t, c, _ := parseBudget(g.Operation.Target)
				s.bonus.tokens -= t
				s.bonus.cost -= c
			}
			s.mu.Unlock()
			if serr := link.Send(api.Command{Type: api.CmdRevokeGrant, ID: id}); serr != nil {
				return granted, denied, serr // the grant might still be in force
			}
			s.event(api.Event{Category: "approval", Action: "grant_ended", Decision: api.Deny,
				Evidence: map[string]any{"id": id, "op": g.Operation.Op, "target": g.Operation.Target, "reason": cerr.Error()}})
		}
	}
	return granted, denied, nil
}

// resendGrants restores live egress grants after a retry. Budget grants are
// already part of the remaining limits.
func (s *session) resendGrants(link *gatewayLink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.grants {
		if g.Operation.Op == api.OpEgress {
			link.Send(api.Command{Type: api.CmdGrant, Grant: &g})
		}
	}
}

// hookEvents are the ones the adapters install. Anything else is not echoed.
var hookEvents = map[string]bool{"SessionStart": true, "PreToolUse": true, "PostToolUse": true,
	"SubagentStart": true, "SubagentStop": true, "SessionEnd": true}

// hook records what the agent's runtime says it is doing and passes back any
// refusals since the last call. It is a courtesy to the agent, not a control.
func (s *session) hook(body json.RawMessage) any {
	var in struct {
		Event   string `json:"hook_event_name"`
		Session string `json:"session_id"`
		AgentID string `json:"agent_id"`
		Type    string `json:"agent_type"`
		Tool    string `json:"tool_name"`
		Input   struct {
			Command string `json:"command"`
			Path    string `json:"file_path"`
		} `json:"tool_input"`
	}
	if json.Unmarshal(body, &in) != nil {
		return map[string]any{}
	}
	clip := func(v string) string { return string(s.scan.Scrub([]byte(v[:min(len(v), 512)]))) }
	ev := map[string]any{"claude_session": clip(in.Session)}
	for k, v := range map[string]string{"subagent": in.AgentID, "subagent_type": in.Type, "tool": in.Tool, "command": in.Input.Command, "path": in.Input.Path} {
		if v != "" {
			ev[k] = clip(v)
		}
	}
	if !hookEvents[in.Event] {
		in.Event = "unknown"
	}
	s.event(api.Event{Source: api.SourceAgent, Category: "agent", Action: "hook:" + in.Event, Decision: api.Observe, Evidence: ev})
	if in.Event != "PostToolUse" {
		return map[string]any{}
	}
	s.mu.Lock()
	n := s.notices
	s.notices = nil
	s.mu.Unlock()
	if len(n) == 0 {
		return map[string]any{}
	}
	return map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PostToolUse",
		"additionalContext": "StairGate: " + strings.Join(n, "; ") + ". Use the stairgate skill to see the policy or request access."}}
}
