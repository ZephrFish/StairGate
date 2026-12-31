// Package policy loads layered policy documents and merges them into the one
// immutable api.Effective that every enforcement component reads.
//
// # Precedence
//
// Layers apply in this order: built-in floor, global, profile, repository,
// workstream, agent. There is at most one document of each kind, any may be
// absent, and any other order is an error. No layer can undo a restriction
// made by an earlier one. A looser request is not an error: the stricter value
// stays and a Step note records the request.
//
//   - Limits, including network.max_bytes and network.max_requests: the
//     built-in values are defaults, not a floor. A global document replaces
//     each one it states, upwards or downwards. Every later layer, and every
//     layer when there is no global document, takes the minimum, or the maximum
//     for min_free_disk. The value -1 is looser than any number.
//   - Every other built-in value is a floor that global cannot loosen either:
//     DLP formats redact, entropy detect, canary block; approvals.timeout at
//     most 24h.
//   - observability.process is required unless the global or profile document
//     states otherwise. The first of them to state it may choose best_effort;
//     off is raised to best_effort. Every later statement only tightens.
//   - Scalars take the strictest value: ro over rw, block over redact over
//     detect over off, vm over container, required over best_effort over off,
//     terminate over pause, the shorter approvals.timeout.
//   - Deny globs, DLP patterns and canaries accumulate.
//   - Permissions are network.egress, model.allow, model.telemetry,
//     approvals.operations, environment.allow_env and credentials. Nothing is
//     permitted by default. Only the global and profile documents can introduce
//     a permission. Where neither states one, a statement in a repository,
//     workstream or agent document permits nothing. Otherwise a permission
//     holds only if every layer that states the field agrees: egress and models
//     are kept as conjunctive layers, the rest are intersected. Approval tiers
//     take the maximum and TTL the minimum.
//   - filesystem.exceptions, allow_production and allowed_profiles are errors
//     outside the global document. allow_private is honoured only if the global
//     document has an egress section that also grants it for the destination.
//   - environment.class defaults to development and can only rise, through
//     preproduction to production, which is an error unless global sets
//     allow_production. laboratory relaxes gateway checks and is not
//     comparable: only global or profile can choose it, and any other class
//     beside it is an error.
//   - credentials are dropped unless the class is preproduction or laboratory
//     and the global or profile document alone already made it one of those. A
//     later layer cannot make credentials eligible by raising the class.
//   - If global states allowed_profiles, a listed profile is mandatory.
package policy

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"stairgate/internal/api"
)

// Step explains one field stated by one layer. Before equals After when the
// layer changed nothing; Note says why if it asked for something looser.
type Step struct{ Field, Layer, Before, After, Note string }

const builtin = "builtin"

func floor() *api.Effective {
	return &api.Effective{
		Environment:  "development",
		Isolation:    "container",
		Workspace:    "rw",
		FSDeny:       []string{},
		FSExceptions: []string{},
		Egress:       []api.EgressLayer{},
		Models:       [][]string{},
		DLP: api.DLP{
			Formats: "redact", Entropy: "detect", Canary: "block",
			Patterns: []api.DLPPattern{}, Canaries: []string{},
		},
		Limits: api.Limits{
			MaxAgents:        4,
			Duration:         8 * time.Hour,
			Attempts:         3,
			CPUs:             4,
			MemoryBytes:      8 << 30,
			PIDs:             1024,
			WorkspaceBytes:   4 << 30,
			MinFreeDiskBytes: 10e9,
			NetworkBytes:     5 << 30,
			NetworkRequests:  20_000,
			MaxTokens:        100_000_000,
			MaxCostUSD:       100,
		},
		Approvals:      api.Approvals{Operations: map[string]api.ApprovalRule{}, Unattended: "pause", Timeout: maxTimeout},
		Env:            []string{},
		Credentials:    []string{},
		ProcessMonitor: "required",
	}
}

type merger struct {
	eff    *api.Effective
	steps  []Step
	layer  string
	global bool // the current layer is the global document
	grants bool // the current layer may introduce permissions

	allowProduction, globalEgress                                  bool
	classStated, telemetryStated, opsStated, envStated, credStated bool
	monitorStated                                                  bool

	grantedClass string // the class once global and profile have been applied
}

// Merge combines documents given in precedence order. The result shares no
// memory with them.
func Merge(docs []*Document) (*api.Effective, []Step, error) {
	m := &merger{eff: floor(), layer: builtin}
	m.eff.Layers = []api.LayerRef{{Kind: builtin, Name: "floor", Source: builtin, Digest: api.Digest(m.eff)}}
	m.defaults()
	rank := -1
	var allowed []string
	for i, d := range docs {
		if d == nil {
			return nil, nil, fmt.Errorf("policy: document %d is missing", i)
		}
		// Documents may be built in code, so Parse is not the only way in.
		if err := d.validate(); err != nil {
			return nil, nil, fmt.Errorf("policy %s: %w", d.Source, err)
		}
		r := slices.Index(kinds, d.Kind)
		if r <= rank {
			return nil, nil, fmt.Errorf("policy: %s document %q is repeated or out of order; the order is %s", d.Kind, d.Name, strings.Join(kinds, ", "))
		}
		rank = r
		if d.Kind == "global" {
			allowed = d.AllowedProfiles
		}
		if d.Kind == "profile" {
			m.eff.Profile = d.Name
		}
		if err := m.apply(d); err != nil {
			return nil, nil, fmt.Errorf("policy %s: %w", m.layer, err)
		}
	}
	if allowed != nil && !slices.Contains(allowed, m.eff.Profile) {
		return nil, nil, fmt.Errorf("policy: the global document does not allow profile %q", m.eff.Profile)
	}
	m.gateCredentials()
	m.eff.ID = api.Digest(m.eff)
	return m.eff, m.steps, nil
}

func (m *merger) apply(d *Document) error {
	e := m.eff
	m.layer = d.Kind + ":" + d.Name
	m.global = d.Kind == "global"
	m.grants = m.global || d.Kind == "profile"
	e.Layers = append(e.Layers, api.LayerRef{Kind: d.Kind, Name: d.Name, Source: d.Source, Digest: api.Digest(d)})

	if d.AllowProduction != nil {
		m.allowProduction = *d.AllowProduction
	}
	if err := m.class(d.Environment.Class); err != nil {
		return err
	}
	if m.grants {
		m.grantedClass = m.eff.Environment
	}
	m.strictest("isolation", &e.Isolation, d.Isolation, isolations)
	m.strictest("filesystem.workspace", &e.Workspace, d.Filesystem.Workspace, workspaces)
	m.union("filesystem.deny", &e.FSDeny, d.Filesystem.Deny)
	m.union("filesystem.exceptions", &e.FSExceptions, d.Filesystem.Exceptions)
	m.egress(d.Network.Egress)
	m.models(d.Model.Allow)
	m.telemetry(d.Model.Telemetry)

	m.strictest("dlp.formats", &e.DLP.Formats, d.DLP.Formats, actions)
	m.strictest("dlp.entropy", &e.DLP.Entropy, d.DLP.Entropy, actions)
	m.strictest("dlp.canary", &e.DLP.Canary, d.DLP.Canary, actions)
	m.patterns(d.DLP.Patterns)
	m.canaries(d.DLP.Canaries)

	l, w := &e.Limits, &d.Limits
	limit(m, "limits.max_agents", &l.MaxAgents, w.MaxAgents, above, plain)
	limit(m, "limits.duration", &l.Duration, (*time.Duration)(w.Duration), above, plain)
	limit(m, "limits.attempts", &l.Attempts, w.Attempts, above, plain)
	limit(m, "limits.cpus", &l.CPUs, w.CPUs, above, plain)
	limit(m, "limits.memory", &l.MemoryBytes, (*int64)(w.Memory), above, size)
	limit(m, "limits.pids", &l.PIDs, w.PIDs, above, plain)
	limit(m, "limits.workspace", &l.WorkspaceBytes, (*int64)(w.Workspace), above, size)
	limit(m, "limits.min_free_disk", &l.MinFreeDiskBytes, (*int64)(w.MinFreeDisk), below, size)
	limit(m, "network.max_bytes", &l.NetworkBytes, (*int64)(d.Network.MaxBytes), above, size)
	limit(m, "network.max_requests", &l.NetworkRequests, d.Network.MaxRequests, above, plain)
	limit(m, "limits.max_tokens", &l.MaxTokens, w.MaxTokens, aboveOrUnlimited, orNone)
	limit(m, "limits.max_cost_usd", &l.MaxCostUSD, w.MaxCostUSD, aboveOrUnlimited, orNone)

	m.approvals(d.Approvals.Operations)
	m.strictest("approvals.unattended", &e.Approvals.Unattended, d.Approvals.Unattended, unattended)
	m.timeout((*time.Duration)(d.Approvals.Timeout))
	m.intersect("environment.allow_env", &e.Env, &m.envStated, d.Environment.AllowEnv)
	m.intersect("credentials", &e.Credentials, &m.credStated, d.Credentials)
	m.monitor(d.Observability.Process)
	return nil
}

func (m *merger) step(field, before, after, note string) {
	m.steps = append(m.steps, Step{Field: field, Layer: m.layer, Before: before, After: after, Note: note})
}

// defaults records the built-in values as the first step of each field.
func (m *merger) defaults() {
	e, l := m.eff, &m.eff.Limits
	for _, f := range [][2]string{
		{"environment.class", e.Environment},
		{"isolation", e.Isolation},
		{"filesystem.workspace", e.Workspace},
		{"network.egress", "none"},
		{"model.allow", "none"},
		{"model.telemetry", "false"},
		{"dlp.formats", e.DLP.Formats},
		{"dlp.entropy", e.DLP.Entropy},
		{"dlp.canary", e.DLP.Canary},
		{"limits.max_agents", plain(l.MaxAgents)},
		{"limits.duration", plain(l.Duration)},
		{"limits.attempts", plain(l.Attempts)},
		{"limits.cpus", plain(l.CPUs)},
		{"limits.memory", size(l.MemoryBytes)},
		{"limits.pids", plain(l.PIDs)},
		{"limits.workspace", size(l.WorkspaceBytes)},
		{"limits.min_free_disk", size(l.MinFreeDiskBytes)},
		{"network.max_bytes", size(l.NetworkBytes)},
		{"network.max_requests", plain(l.NetworkRequests)},
		{"limits.max_tokens", orNone(l.MaxTokens)},
		{"limits.max_cost_usd", orNone(l.MaxCostUSD)},
		{"approvals.operations", "none"},
		{"approvals.unattended", e.Approvals.Unattended},
		{"approvals.timeout", plain(e.Approvals.Timeout)},
		{"environment.allow_env", "none"},
		{"credentials", "none"},
		{"observability.process", e.ProcessMonitor},
	} {
		m.step(f[0], "", f[1], "")
	}
}

func looser(asked string) string {
	return "asked for " + asked + ", which is looser; the stricter value stays"
}

const noGrant = "neither the global nor the profile document permits any, and this layer cannot introduce permissions"

func (m *merger) strictest(field string, cur *string, want string, order []string) {
	if want == "" {
		return
	}
	before, note := *cur, ""
	if slices.Index(order, want) >= slices.Index(order, before) {
		*cur = want
	} else {
		note = looser(want)
	}
	m.step(field, before, *cur, note)
}

func (m *merger) monitor(want string) {
	cur := &m.eff.ProcessMonitor
	if want == "" || m.monitorStated || !m.grants {
		m.strictest("observability.process", cur, want, monitors)
		return
	}
	m.monitorStated = true
	before, note := *cur, ""
	*cur = want
	if want == "off" {
		*cur, note = "best_effort", looser(want)
	}
	m.step("observability.process", before, *cur, note)
}

func (m *merger) class(want string) error {
	if want == "" {
		return nil
	}
	cur := &m.eff.Environment
	if want == production && !m.allowProduction {
		return errors.New("environment.class production requires allow_production in the global document")
	}
	if want == laboratory || *cur == laboratory {
		if *cur != want && (m.classStated || !m.grants) {
			return fmt.Errorf("environment.class %s conflicts with %s", want, *cur)
		}
		m.step("environment.class", *cur, want, "")
		*cur = want
	} else {
		m.strictest("environment.class", cur, want, classes)
	}
	m.classStated = true
	return nil
}

// gateCredentials runs after every layer, since the final class matters too.
func (m *merger) gateCredentials() {
	cur := &m.eff.Credentials
	if len(*cur) == 0 || slices.Contains(credentialed, m.grantedClass) && slices.Contains(credentialed, m.eff.Environment) {
		return
	}
	before := list(*cur)
	*cur = []string{}
	m.layer = builtin
	m.step("credentials", before, "none", "credentials need environment.class preproduction or laboratory, set by the global or profile document")
}

func (m *merger) union(field string, cur *[]string, want []string) {
	if want == nil {
		return
	}
	before := list(*cur)
	for _, v := range want {
		if !slices.Contains(*cur, v) {
			*cur = append(*cur, v)
		}
	}
	m.step(field, before, list(*cur), "")
}

func (m *merger) intersect(field string, cur *[]string, stated *bool, want []string) {
	if want == nil {
		return
	}
	before, note := list(*cur), ""
	switch {
	case !*stated && m.grants:
		*stated = true
		for _, v := range want {
			if !slices.Contains(*cur, v) {
				*cur = append(*cur, v)
			}
		}
	case !*stated:
		if len(want) > 0 {
			note = noGrant
		}
	default:
		var refused []string
		for _, v := range want {
			if !slices.Contains(*cur, v) {
				refused = append(refused, v)
			}
		}
		if refused != nil {
			note = "not permitted by an earlier layer: " + list(refused)
		}
		*cur = slices.DeleteFunc(*cur, func(v string) bool { return !slices.Contains(want, v) })
	}
	m.step(field, before, list(*cur), note)
}

func (m *merger) egress(want []api.EgressRule) {
	if want == nil {
		return
	}
	e := m.eff
	if m.global {
		m.globalEgress = true
	}
	var notes, wider []string
	before := "none"
	if n := len(e.Egress); n > 0 {
		before = rules(e.Egress[n-1].Rules)
	} else if !m.grants {
		// An explicit empty layer keeps the later statement from granting anything.
		e.Egress = append(e.Egress, api.EgressLayer{Layer: builtin, Rules: []api.EgressRule{}})
		if len(want) > 0 {
			notes = append(notes, noGrant)
		}
	}
	added := api.EgressLayer{Layer: m.layer, Rules: make([]api.EgressRule, 0, len(want))}
	private := false
	for _, r := range want {
		r.Ports = slices.Clone(r.Ports)
		if r.Purpose == "" {
			r.Purpose = "service"
		}
		if r.AllowPrivate && !m.globalEgress {
			r.AllowPrivate, private = false, true
		}
		if len(notes) == 0 && !coveredByAll(e.Egress, r) {
			wider = append(wider, rules([]api.EgressRule{r}))
		}
		added.Rules = append(added.Rules, r)
	}
	if private {
		notes = append(notes, "allow_private ignored: the global document has no egress section granting it")
	}
	if wider != nil {
		notes = append(notes, "wider than earlier layers, which still apply: "+list(wider))
	}
	e.Egress = append(e.Egress, added)
	after := rules(added.Rules)
	if len(e.Egress) > 1 {
		after += " (and every earlier layer)"
	}
	m.step("network.egress", before, after, strings.Join(notes, "; "))
}

// coveredByAll reports whether one rule in every layer covers each port of r.
func coveredByAll(layers []api.EgressLayer, r api.EgressRule) bool {
	for _, port := range portsOf(r) {
		for _, l := range layers {
			if !slices.ContainsFunc(l.Rules, func(up api.EgressRule) bool {
				return hostCovers(up.Host, r.Host) && slices.Contains(portsOf(up), port) && (up.AllowPrivate || !r.AllowPrivate)
			}) {
				return false
			}
		}
	}
	return true
}

func portsOf(r api.EgressRule) []int {
	if len(r.Ports) == 0 {
		return []int{443}
	}
	return r.Ports
}

func hostCovers(up, low string) bool {
	up, low = strings.ToLower(up), strings.ToLower(low)
	suffix, wild := strings.CutPrefix(up, "*")
	return up == low || wild && strings.HasSuffix(low, suffix)
}

func (m *merger) models(want []string) {
	if want == nil {
		return
	}
	e, note, before := m.eff, "", "none"
	if n := len(e.Models); n > 0 {
		before = list(e.Models[n-1])
		var wider []string
		for _, w := range want {
			for _, l := range e.Models {
				if !slices.ContainsFunc(l, func(up string) bool { ok, _ := path.Match(up, w); return ok || up == w }) {
					wider = append(wider, w)
					break
				}
			}
		}
		if wider != nil {
			note = "wider than earlier layers, which still apply: " + list(wider)
		}
	} else if !m.grants {
		e.Models = append(e.Models, []string{})
		if len(want) > 0 {
			note = noGrant
		}
	}
	e.Models = append(e.Models, append([]string{}, want...))
	after := list(want)
	if len(e.Models) > 1 {
		after += " (and every earlier layer)"
	}
	m.step("model.allow", before, after, note)
}

func (m *merger) telemetry(want *bool) {
	if want == nil {
		return
	}
	cur := &m.eff.Telemetry
	before, note := *cur, ""
	switch {
	case !*want:
		*cur = false
	case !m.telemetryStated && m.grants:
		*cur = true
	case !m.telemetryStated:
		note = noGrant
	case !*cur:
		note = looser("true")
	}
	m.telemetryStated = true
	m.step("model.telemetry", strconv.FormatBool(before), strconv.FormatBool(*cur), note)
}

func (m *merger) patterns(want []api.DLPPattern) {
	if want == nil {
		return
	}
	cur := &m.eff.DLP.Patterns
	names := func() string {
		out := make([]string, len(*cur))
		for i, p := range *cur {
			out[i] = p.Name + "=" + p.Action
		}
		return list(out)
	}
	before := names()
	var weaker []string
	for _, p := range want {
		i := slices.IndexFunc(*cur, func(c api.DLPPattern) bool { return c.Name == p.Name && c.Regex == p.Regex })
		if i < 0 {
			*cur = append(*cur, p)
		} else if slices.Index(actions, p.Action) >= slices.Index(actions, (*cur)[i].Action) {
			(*cur)[i].Action = p.Action
		} else {
			weaker = append(weaker, p.Name+"="+p.Action)
		}
	}
	note := ""
	if weaker != nil {
		note = looser(list(weaker))
	}
	m.step("dlp.patterns", before, names(), note)
}

// canaries records counts only: the values must not reach output.
func (m *merger) canaries(want []string) {
	if want == nil {
		return
	}
	cur := &m.eff.DLP.Canaries
	before := len(*cur)
	for _, c := range want {
		if !slices.Contains(*cur, c) {
			*cur = append(*cur, c)
		}
	}
	m.step("dlp.canaries", fmt.Sprintf("%d values", before), fmt.Sprintf("%d values", len(*cur)), "")
}

func (m *merger) approvals(want map[string]Rule) {
	if want == nil {
		return
	}
	cur := m.eff.Approvals.Operations
	before := approvable(cur)
	var notes []string
	switch {
	case !m.opsStated && m.grants:
		m.opsStated = true
		for op, r := range want {
			cur[op] = api.ApprovalRule{Tiers: r.Tiers, TTL: time.Duration(r.TTL)}
		}
	case !m.opsStated:
		if len(want) > 0 {
			notes = append(notes, noGrant)
		}
	default:
		for _, op := range operations {
			have, was := cur[op]
			r, asks := want[op]
			switch {
			case was && !asks:
				delete(cur, op)
			case asks && !was:
				notes = append(notes, op+" is not approvable in an earlier layer")
			case was:
				if r.Tiers < have.Tiers || time.Duration(r.TTL) > have.TTL {
					notes = append(notes, op+" "+looser(rule(api.ApprovalRule{Tiers: r.Tiers, TTL: time.Duration(r.TTL)})))
				}
				cur[op] = api.ApprovalRule{Tiers: max(have.Tiers, r.Tiers), TTL: min(have.TTL, time.Duration(r.TTL))}
			}
		}
	}
	m.step("approvals.operations", before, approvable(cur), strings.Join(notes, "; "))
}

func (m *merger) timeout(want *time.Duration) {
	if want == nil {
		return
	}
	cur := &m.eff.Approvals.Timeout
	before, note := *cur, ""
	if *want > before {
		note = looser(want.String())
	}
	*cur = min(before, *want)
	m.step("approvals.timeout", before.String(), cur.String(), note)
}

func limit[T number](m *merger, field string, cur, want *T, isLooser func(a, b T) bool, show func(T) string) {
	if want == nil {
		return
	}
	before, note := *cur, ""
	switch {
	case m.global:
		*cur = *want
		if isLooser(*want, before) {
			note = "global raises the built-in default"
		}
	case isLooser(*want, before):
		note = looser(show(*want))
	default:
		*cur = *want
	}
	m.step(field, show(before), show(*cur), note)
}

func above[T number](a, b T) bool            { return a > b }
func below[T number](a, b T) bool            { return a < b }
func aboveOrUnlimited[T number](a, b T) bool { return b >= 0 && (a < 0 || a > b) }

func plain[T number](v T) string { return fmt.Sprint(v) }

func orNone[T number](v T) string {
	if v < 0 {
		return "unlimited"
	}
	return fmt.Sprint(v)
}

// size prints the largest unit that represents v exactly.
func size(v int64) string {
	if v == 0 {
		return "0B"
	}
	for _, u := range []struct {
		n    int64
		name string
	}{{1 << 40, "TiB"}, {1e12, "TB"}, {1 << 30, "GiB"}, {1e9, "GB"}, {1 << 20, "MiB"}, {1e6, "MB"}, {1 << 10, "KiB"}, {1e3, "KB"}} {
		if v%u.n == 0 {
			return strconv.FormatInt(v/u.n, 10) + u.name
		}
	}
	return strconv.FormatInt(v, 10) + "B"
}

func list(v []string) string {
	if len(v) == 0 {
		return "none"
	}
	return strings.Join(v, ", ")
}

func rules(rs []api.EgressRule) string {
	var out []string
	for _, r := range rs {
		for _, p := range portsOf(r) {
			s := api.JoinHostPort(r.Host, p)
			if r.AllowPrivate {
				s += " (private)"
			}
			out = append(out, s)
		}
	}
	return list(out)
}

func rule(r api.ApprovalRule) string { return fmt.Sprintf("tiers=%d ttl=%s", r.Tiers, r.TTL) }

func approvable(ops map[string]api.ApprovalRule) string {
	var out []string
	for _, op := range operations {
		if r, ok := ops[op]; ok {
			out = append(out, op+" "+rule(r))
		}
	}
	return list(out)
}
