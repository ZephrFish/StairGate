package evidence

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"stairgate/internal/api"
)

// Bounds on what one summary keeps, since the worker decides how many distinct
// names there are. Everything dropped is counted.
const (
	maxDistinct    = 500
	maxEntries     = 200
	maxText        = 300
	maxNearby      = 5
	nearWindow     = 2 * time.Second
	maxRecentProcs = 256
	maxOpen        = 10_000 // connections in flight at once
)

// Summary is what a report is made of.
type Summary struct {
	Sessions []*SessionSummary `json:"sessions"`
}

// SessionSummary covers one session. Everything outside SelfReported comes from
// the controller, the gateway or the observer.
type SessionSummary struct {
	Session string `json:"session"`
	Stats
	Agents       []*AgentSummary `json:"agents"`
	SelfReported SelfReported    `json:"self_reported"`
}

// AgentSummary covers one agent. Agent is empty for events about the session.
type AgentSummary struct {
	Agent string `json:"agent"`
	Stats
}

// Stats are the enforcement-side figures of a session or an agent.
type Stats struct {
	First      time.Time      `json:"first"`
	Last       time.Time      `json:"last"`
	Events     int            `json:"events"`
	ByCategory map[string]int `json:"by_category"`
	ByDecision map[string]int `json:"by_decision"`

	DeniedDestinations Tally        `json:"denied_destinations"`
	DLP                Tally        `json:"dlp"` // "category (action)"
	Processes          Tally        `json:"processes"`
	FilesRead          Tally        `json:"files_read"`
	FilesWritten       Tally        `json:"files_written"`
	FilesChanged       Tally        `json:"files_changed"` // created, deleted, renamed, or in the workspace diff
	FailedAccess       Tally        `json:"failed_access"`
	Connections        []Connection `json:"connections"`
	ConnectionsOmitted int          `json:"connections_omitted"`
	NeverClosed        Entries      `json:"never_closed"`  // admitted, but no closing event: bytes unknown
	NotExported        Tally        `json:"not_exported"`  // workspace paths left out of the export
	PatchApplied       Entries      `json:"patch_applied"` // steps of applying the result to the repository

	Usage     Usage     `json:"usage"`
	Resources Resources `json:"resources"`

	Approvals      Entries       `json:"approvals"`
	Terminations   Entries       `json:"unexpected_terminations"`
	ClockChecks    ClockChecks   `json:"clock_checks"`
	CoverageGaps   []string      `json:"coverage_gaps"`
	Correlations   []Correlation `json:"correlations"`
	CorrelationsOm int           `json:"correlations_omitted"`

	conns                 map[connKey]*Connection
	open                  map[string]*api.Event // opening events by conn, until closed
	untracked             int                   // opening events beyond maxOpen
	applying              map[string]int        // unfinished patch applications by digest
	lost, overCap         int64
	truncated, opaque     int
	observer, observerBad int
	eventCap, gatewayLost int
}

// Count is a name and how often it occurred.
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Tally counts distinct names, most frequent first. Omitted is the number of
// occurrences of names that did not fit.
type Tally struct {
	Items   []Count `json:"items"`
	Omitted int     `json:"omitted"`
	n       map[string]int
}

func (t *Tally) add(name string) { t.addN(name, 1) }

func (t *Tally) addN(name string, n int) {
	if t.n == nil {
		t.n = map[string]int{}
	}
	if _, ok := t.n[name]; !ok && len(t.n) >= maxDistinct {
		t.Omitted += n
		return
	}
	t.n[name] += n
}

func (t *Tally) total() int {
	n := t.Omitted
	for _, c := range t.n {
		n += c
	}
	return n
}

func (t *Tally) finish() {
	t.Items = make([]Count, 0, len(t.n))
	for name, n := range t.n {
		t.Items = append(t.Items, Count{name, n})
	}
	slices.SortFunc(t.Items, func(a, b Count) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
	})
}

// Connection aggregates the connections to one destination with one outcome.
type Connection struct {
	Destination string `json:"destination"`
	Decision    string `json:"decision"`
	Outcome     string `json:"outcome"`
	Visibility  string `json:"visibility"`
	Source      string `json:"source"`
	Count       int    `json:"count"`
	BytesOut    int64  `json:"bytes_out"`
	BytesIn     int64  `json:"bytes_in"`
	// Set for connections without a closing event; the byte counts are then 0.
	BytesUnknown bool `json:"bytes_unknown,omitempty"`
}

type connKey struct{ dest, decision, outcome, visibility, source string }

// Usage keeps what was measured apart from what was calculated.
type Usage struct {
	Measured struct {
		ModelRequests    int64 `json:"model_requests"`
		InputTokens      int64 `json:"input_tokens"`
		OutputTokens     int64 `json:"output_tokens"`
		CacheReadTokens  int64 `json:"cache_read_tokens"`
		CacheWriteTokens int64 `json:"cache_write_tokens"`
		NetworkRequests  int64 `json:"network_requests"`
		BytesOut         int64 `json:"bytes_out"`
		BytesIn          int64 `json:"bytes_in"`
		Denied           int64 `json:"denied"`
	} `json:"measured"`
	Estimated struct {
		CostUSD  float64 `json:"cost_usd"`
		Complete bool    `json:"complete"` // false if a model without a known price was used
	} `json:"estimated"`
	Reported bool `json:"reported"` // false if no usage was ever recorded
}

func (u *Usage) add(a api.Usage) {
	m := &u.Measured
	m.ModelRequests += a.ModelRequests
	m.InputTokens += a.InputTokens
	m.OutputTokens += a.OutputTokens
	m.CacheReadTokens += a.CacheReadTokens
	m.CacheWriteTokens += a.CacheWriteTokens
	m.NetworkRequests += a.NetworkRequests
	m.BytesOut += a.BytesOut
	m.BytesIn += a.BytesIn
	m.Denied += a.Denied
	u.Estimated.CostUSD += a.EstimatedCostUSD
	u.Estimated.Complete = (u.Estimated.Complete || !u.Reported) && (a.CostKnown || a.ModelRequests == 0)
	u.Reported = true
}

// Resources are the highest values seen.
type Resources struct {
	CPUSeconds    float64 `json:"cpu_seconds"`
	MemoryPeak    int64   `json:"memory_peak"`
	PIDs          int64   `json:"pids"`
	WorkspaceUsed int64   `json:"workspace_used"`
}

// ClockChecks summarises the comparisons between the host and engine clocks.
type ClockChecks struct {
	Count     int   `json:"count"`
	MaxSkewMS int64 `json:"max_skew_ms"` // largest magnitude, sign kept
}

// Entry is one notable event.
type Entry struct {
	Time     time.Time    `json:"time"`
	Agent    string       `json:"agent,omitempty"`
	Action   string       `json:"action"`
	Decision api.Decision `json:"decision"`
	Detail   string       `json:"detail"`
}

// Entries is a bounded list of events, oldest first.
type Entries struct {
	Items   []Entry `json:"items"`
	Omitted int     `json:"omitted"`
}

func (l *Entries) add(e *api.Event, detail string) {
	if len(l.Items) >= maxEntries {
		l.Omitted++
		return
	}
	l.Items = append(l.Items, Entry{e.Time, e.Agent, e.Action, e.Decision, clip(detail)})
}

// SelfReported is what the controlled agents said about themselves. It is not
// evidence of anything except that it was said.
type SelfReported struct {
	Events   int     `json:"events"`
	ByAction Tally   `json:"by_action"`
	Entries  Entries `json:"entries"`
}

// Correlation lists process activity of the same agent close in time to a
// refused connection. Proximity is a lead for a reader, not proof of cause.
type Correlation struct {
	Time        time.Time       `json:"time"`
	Agent       string          `json:"agent"`
	Destination string          `json:"destination"`
	Nearby      []NearbyProcess `json:"nearby"`
}

// NearbyProcess is a process event and its distance from the denial.
type NearbyProcess struct {
	OffsetMS int64  `json:"offset_ms"` // negative is before the denial
	Action   string `json:"action"`
	PID      int64  `json:"pid"`
	PPID     int64  `json:"ppid"`
	Comm     string `json:"comm"`
	Path     string `json:"path"`

	at time.Time
}

// Summariser builds a Summary from a stream of events, for logs that do not
// fit in memory. The zero value is ready to use.
type Summariser struct {
	sessions map[string]*sessionState
	order    []*sessionState
}

type sessionState struct {
	sum    *SessionSummary
	agents map[string]*agentState
}

type agentState struct {
	sum     *AgentSummary
	usage   map[string]*api.Usage // latest running total per workload
	recent  []NearbyProcess
	pending []*Correlation // still inside their window
	all     []*Correlation
	omitted int
}

// Summarise summarises events, which must be in log order.
func Summarise(events []api.Event) *Summary {
	var s Summariser
	for i := range events {
		s.Add(events[i])
	}
	return s.Summary()
}

// Add takes the next event in log order.
func (s *Summariser) Add(e api.Event) {
	ss := s.sessions[e.Session]
	if ss == nil {
		if s.sessions == nil {
			s.sessions = map[string]*sessionState{}
		}
		ss = &sessionState{sum: &SessionSummary{Session: e.Session}, agents: map[string]*agentState{}}
		s.sessions[e.Session] = ss
		s.order = append(s.order, ss)
	}
	if e.Source == api.SourceAgent {
		r := &ss.sum.SelfReported
		r.Events++
		r.ByAction.add(clip(e.Action))
		r.Entries.add(&e, describe(e.Evidence))
		return
	}
	as := ss.agents[e.Agent]
	if as == nil {
		as = &agentState{sum: &AgentSummary{Agent: e.Agent}, usage: map[string]*api.Usage{}}
		ss.agents[e.Agent] = as
	}
	ss.sum.Stats.add(&e)
	as.sum.Stats.add(&e)
	as.addUsage(&e)
	as.correlate(&e)
}

func (s *Stats) add(e *api.Event) {
	if s.Events == 0 || e.Time.Before(s.First) {
		s.First = e.Time
	}
	if e.Time.After(s.Last) {
		s.Last = e.Time
	}
	if s.ByCategory == nil {
		s.ByCategory, s.ByDecision = map[string]int{}, map[string]int{}
	}
	s.Events++
	s.ByCategory[e.Category]++
	s.ByDecision[string(e.Decision)]++

	ev := e.Evidence
	if isTrue(ev["truncated"]) || isTrue(ev["oversized"]) {
		s.truncated++
	}
	if e.Source == api.SourceObserver {
		s.observer++
	}
	if v, ok := number(ev["lost"]); ok {
		if e.Action == "observer_file_events_capped" {
			s.overCap += int64(v)
		} else {
			s.lost += int64(v)
		}
	}
	switch observer := text(ev["observer"]); {
	case observer == "attached":
		s.observer++
	case e.Action == "observer_event_cap":
		s.eventCap++
	case observer == "missing", observer == "exited":
		s.observerBad++
	}
	if v, ok := number(ev["skew_ms"]); ok {
		s.ClockChecks.Count++
		if math.Abs(v) > math.Abs(float64(s.ClockChecks.MaxSkewMS)) {
			s.ClockChecks.MaxSkewMS = int64(v)
		}
	}
	for _, f := range objects(ev["findings"]) {
		s.DLP.add(clip(text(f["category"]) + " (" + text(f["action"]) + ")"))
	}

	switch e.Category {
	case "network", "model":
		if e.Action == "gateway_records_lost" {
			s.gatewayLost++
		} else {
			s.addConnection(e)
		}
	case "process":
		if e.Action == "exec" {
			s.Processes.add(clip(cmp.Or(text(ev["path"]), text(ev["comm"]))))
		}
	case "filesystem":
		s.addFile(ev)
	case "workspace":
		s.addWorkspace(e)
	case "resource":
		r := &s.Resources
		r.CPUSeconds = max(r.CPUSeconds, orZero(ev["cpu_seconds"]))
		r.MemoryPeak = max(r.MemoryPeak, int64(orZero(ev["memory_peak"])))
		r.PIDs = max(r.PIDs, int64(orZero(ev["pids"])))
		r.WorkspaceUsed = max(r.WorkspaceUsed, int64(orZero(ev["workspace_used"])))
	case "approval":
		s.Approvals.add(e, describe(ev))
	}
	if isTrue(ev["unexpected"]) || e.Category == "lifecycle" && e.Decision == api.Failed {
		s.Terminations.add(e, describe(ev))
	}
}

func destination(ev map[string]any) string {
	host := text(ev["host"])
	if host == "" {
		return clip(cmp.Or(text(ev["dest"]), text(ev["target"])))
	}
	if port, ok := number(ev["port"]); ok && port > 0 {
		host = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	return clip(host)
}

func denied(d api.Decision) bool { return d == api.Deny || d == api.Failed }

// connectErrors are Linux errnos; the host's own numbering may differ.
var connectErrors = map[int]string{
	1: "EPERM", 2: "ENOENT", 11: "EAGAIN", 13: "EACCES", 101: "ENETUNREACH", 106: "EISCONN",
	110: "ETIMEDOUT", 111: "ECONNREFUSED", 113: "EHOSTUNREACH", 114: "EALREADY", 115: "EINPROGRESS",
}

// addConnection counts a connection once, at its closing event. The opening
// event with the same conn is held until then, and lends its destination to
// closing events that name none.
func (s *Stats) addConnection(e *api.Event) {
	ev := e.Evidence
	conn := text(ev["conn"])
	if conn != "" && (e.Action == "connect_open" || e.Action == "request_open") {
		if len(s.open) >= maxOpen {
			s.untracked++
			return
		}
		if s.open == nil {
			s.open = map[string]*api.Event{}
		}
		s.open[conn] = e
		return
	}
	dest, visibility := destination(ev), text(ev["visibility"])
	if conn != "" {
		if o := s.open[conn]; o != nil {
			dest = cmp.Or(dest, destination(o.Evidence))
			visibility = cmp.Or(visibility, text(o.Evidence["visibility"]))
			delete(s.open, conn)
		}
		if dest == "" && e.Category == "model" {
			dest = "(model provider)" // its opening event is missing
		}
	}
	// Refusals of model requests have no destination and are not connections.
	if dest == "" || e.Category == "model" && conn == "" {
		return
	}
	outcome := text(ev["outcome"])
	if ret, ok := number(ev["ret"]); ok && outcome == "" {
		if outcome = "connected"; ret < 0 {
			outcome = connectErrors[int(-ret)]
			if outcome == "" {
				outcome = fmt.Sprintf("errno %d", int(-ret))
			}
		}
	}
	// The gateway reports repeated refusals as one event with a count.
	n := max(1, int(orZero(ev["count"])))
	if denied(e.Decision) {
		s.DeniedDestinations.addN(dest, n)
	}
	s.count(connKey{dest, string(e.Decision), clip(outcome), clip(visibility), string(e.Source)},
		n, int64(orZero(ev["bytes_out"])), int64(orZero(ev["bytes_in"])), false)
}

func (s *Stats) count(k connKey, n int, out, in int64, unknown bool) {
	if k.visibility != "" && k.visibility != "content" {
		s.opaque += n
	}
	c := s.conns[k]
	if c == nil {
		if len(s.conns) >= maxDistinct {
			s.ConnectionsOmitted += n
			return
		}
		if s.conns == nil {
			s.conns = map[connKey]*Connection{}
		}
		c = &Connection{Destination: k.dest, Decision: k.decision, Outcome: k.outcome, Visibility: k.visibility, Source: k.source, BytesUnknown: unknown}
		s.conns[k] = c
	}
	c.Count += n
	c.BytesOut += out
	c.BytesIn += in
}

// neverClosed is the outcome of a connection without a closing event.
const neverClosed = "never closed"

func (s *Stats) finishOpen() (n int) {
	left := slices.SortedFunc(maps.Values(s.open), func(a, b *api.Event) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(text(a.Evidence["conn"]), text(b.Evidence["conn"])))
	})
	for _, e := range left {
		dest := destination(e.Evidence)
		s.NeverClosed.add(e, dest)
		s.count(connKey{dest, string(e.Decision), neverClosed, clip(text(e.Evidence["visibility"])), string(e.Source)}, 1, 0, 0, true)
	}
	return len(left)
}

func (s *Stats) addWorkspace(e *api.Event) {
	ev := e.Evidence
	switch e.Action {
	case "not_exported":
		sample := texts(ev["sample"])
		for _, p := range sample {
			s.NotExported.add(clip(p))
		}
		s.NotExported.Omitted += max(0, int(orZero(ev["count"]))-len(sample))
	case "applying", "applied":
		s.PatchApplied.add(e, describe(ev))
		if s.applying == nil {
			s.applying = map[string]int{}
		}
		if digest := text(ev["digest"]); e.Action == "applying" {
			s.applying[digest]++
		} else if s.applying[digest] > 0 {
			s.applying[digest]--
		}
	default:
		s.addFile(ev)
	}
}

func (s *Stats) addFile(ev map[string]any) {
	for _, c := range objects(ev["changes"]) {
		// filesystem.Change marshals with capitals.
		if p := cmp.Or(text(c["path"]), text(c["Path"])); p != "" {
			s.FilesChanged.add(clip(p))
		}
	}
	path := clip(text(ev["path"]))
	if path == "" {
		return
	}
	if ret, ok := number(ev["ret"]); ok && ret < 0 {
		s.FailedAccess.add(path)
		return
	}
	op := text(ev["op"])
	if op == "open" {
		// O_WRONLY or O_RDWR
		if op = "read"; int64(orZero(ev["flags"]))&3 != 0 {
			op = "write"
		}
	}
	switch op {
	case "read":
		s.FilesRead.add(path)
	case "write", "truncate":
		s.FilesWritten.add(path)
	case "create":
		s.FilesWritten.add(path)
		s.FilesChanged.add(path)
	case "unlink", "added", "modified", "deleted":
		s.FilesChanged.add(path)
	case "rename":
		s.FilesChanged.add(path)
		if to := text(ev["to"]); to != "" {
			s.FilesChanged.add(clip(to))
		}
	}
}

// addUsage keeps the latest running total per workload. A total that shrank
// means a restarted gateway, so the old total is banked.
func (a *agentState) addUsage(e *api.Event) {
	raw := e.Evidence
	if inner, ok := raw["usage"].(map[string]any); ok {
		raw = inner
	} else if u, ok := raw["usage"].(api.Usage); ok {
		a.setUsage(e.Workload, u)
		return
	} else if u, ok := raw["usage"].(*api.Usage); ok && u != nil {
		a.setUsage(e.Workload, *u)
		return
	}
	if _, ok := raw["model_requests"]; !ok {
		return
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return
	}
	var u api.Usage
	if json.Unmarshal(b, &u) == nil {
		a.setUsage(e.Workload, u)
	}
}

func (a *agentState) setUsage(workload string, u api.Usage) {
	if old := a.usage[workload]; old != nil && (u.ModelRequests < old.ModelRequests || u.NetworkRequests < old.NetworkRequests || u.Tokens() < old.Tokens()) {
		a.sum.Usage.add(*old)
	}
	a.usage[workload] = &u
}

func (a *agentState) correlate(e *api.Event) {
	live := a.pending[:0]
	for _, c := range a.pending {
		if e.Time.Sub(c.Time) <= nearWindow {
			live = append(live, c)
		}
	}
	a.pending = live

	switch {
	case e.Category == "process":
		p := NearbyProcess{Action: clip(e.Action), PID: int64(orZero(e.Evidence["pid"])), PPID: int64(orZero(e.Evidence["ppid"])),
			Comm: clip(text(e.Evidence["comm"])), Path: clip(text(e.Evidence["path"])), at: e.Time}
		if p.PID == 0 {
			return
		}
		for _, c := range a.pending {
			c.near(p)
		}
		if len(a.recent) == maxRecentProcs {
			a.recent = append(a.recent[:0], a.recent[maxRecentProcs/2:]...)
		}
		a.recent = append(a.recent, p)
	case e.Category == "network" && denied(e.Decision) && !isTrue(e.Evidence["repeated"]): // a repeat count is not a moment
		dest := destination(e.Evidence)
		if dest == "" {
			return
		}
		if len(a.all) >= maxEntries {
			a.omitted++
			return
		}
		c := &Correlation{Time: e.Time, Agent: e.Agent, Destination: dest}
		for _, p := range a.recent {
			c.near(p)
		}
		a.all = append(a.all, c)
		a.pending = append(a.pending, c)
	}
}

// near keeps the maxNearby closest events.
func (c *Correlation) near(p NearbyProcess) {
	d := p.at.Sub(c.Time)
	if d.Abs() > nearWindow {
		return
	}
	p.OffsetMS = d.Milliseconds()
	c.Nearby = append(c.Nearby, p)
	slices.SortStableFunc(c.Nearby, func(x, y NearbyProcess) int {
		return cmp.Compare(x.at.Sub(c.Time).Abs(), y.at.Sub(c.Time).Abs())
	})
	c.Nearby = c.Nearby[:min(len(c.Nearby), maxNearby)]
}

// Summary returns the result. The Summariser must not be used afterwards.
func (s *Summariser) Summary() *Summary {
	out := &Summary{Sessions: make([]*SessionSummary, 0, len(s.order))}
	for _, ss := range s.order {
		sum := ss.sum
		for _, name := range slices.Sorted(maps.Keys(ss.agents)) {
			a := ss.agents[name]
			for _, workload := range slices.Sorted(maps.Keys(a.usage)) {
				a.sum.Usage.add(*a.usage[workload])
			}
			if a.sum.Usage.Reported {
				sum.Usage.merge(&a.sum.Usage)
			}
			for _, c := range a.all {
				a.sum.Correlations = append(a.sum.Correlations, *c)
			}
			a.sum.CorrelationsOm = a.omitted
			sum.Correlations = append(sum.Correlations, a.sum.Correlations...)
			sum.CorrelationsOm += a.omitted
			a.sum.Stats.finish(name != "")
			sum.Agents = append(sum.Agents, a.sum)
		}
		slices.SortStableFunc(sum.Correlations, func(x, y Correlation) int { return x.Time.Compare(y.Time) })
		sum.Stats.finish(true)
		// The session total can hide an agent that nobody observed.
		for _, a := range sum.Agents {
			if a.Agent != "" && a.observer == 0 && sum.observer > 0 {
				sum.CoverageGaps = append(sum.CoverageGaps, "no observer events for agent "+clip(a.Agent))
			}
		}
		sum.SelfReported.ByAction.finish()
		out.Sessions = append(out.Sessions, sum)
	}
	return out
}

func (u *Usage) merge(o *Usage) {
	m := o.Measured
	u.add(api.Usage{
		ModelRequests: m.ModelRequests, InputTokens: m.InputTokens, OutputTokens: m.OutputTokens,
		CacheReadTokens: m.CacheReadTokens, CacheWriteTokens: m.CacheWriteTokens,
		EstimatedCostUSD: o.Estimated.CostUSD, CostKnown: o.Estimated.Complete,
		NetworkRequests: m.NetworkRequests, BytesOut: m.BytesOut, BytesIn: m.BytesIn, Denied: m.Denied,
	})
}

// finish turns the running counts into the result. workload is false for
// session-level events, where missing observations and usage mean nothing.
func (s *Stats) finish(workload bool) {
	for _, t := range []*Tally{&s.DeniedDestinations, &s.DLP, &s.Processes, &s.FilesRead, &s.FilesWritten, &s.FilesChanged, &s.FailedAccess, &s.NotExported} {
		t.finish()
	}
	open := s.finishOpen()
	for _, c := range s.conns {
		s.Connections = append(s.Connections, *c)
	}
	slices.SortFunc(s.Connections, func(a, b Connection) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Destination, b.Destination), cmp.Compare(a.Decision, b.Decision),
			cmp.Compare(a.Outcome, b.Outcome), cmp.Compare(a.Visibility, b.Visibility), cmp.Compare(a.Source, b.Source))
	})
	gap := func(format string, args ...any) {
		s.CoverageGaps = append(s.CoverageGaps, fmt.Sprintf(format, args...))
	}
	if workload && s.observer == 0 {
		gap("no observer events: process, file and direct connection activity is unknown")
	}
	if s.observerBad > 0 {
		gap("the observer was missing or exited (%d reports)", s.observerBad)
	}
	if s.lost > 0 {
		gap("the observer lost %d kernel events", s.lost)
	}
	if s.overCap > 0 {
		gap("%d file events were over the cap and not recorded", s.overCap)
	}
	if s.eventCap > 0 {
		gap("the observer was stopped at the event cap: later process, file and direct connection activity is unknown")
	}
	if s.gatewayLost > 0 {
		gap("the gateway's final records did not arrive: its last events and totals are missing")
	}
	if open > 0 {
		gap("%d connections were never closed: bytes unknown", open)
	}
	if s.untracked > 0 {
		gap("%d opening events were not matched with closing ones: too many connections at once", s.untracked)
	}
	unfinished := 0
	for _, n := range s.applying {
		unfinished += n
	}
	if unfinished > 0 {
		gap("%d attempts to apply the patch have no record of completion: check the repository", unfinished)
	}
	if n := s.NotExported.total(); n > 0 {
		gap("%d workspace paths were not exported, so the patch does not show them", n)
	}
	if s.truncated > 0 {
		gap("%d events carry a truncated value", s.truncated)
	}
	if s.opaque > 0 {
		gap("%d connection events had content the gateway could not inspect", s.opaque)
	}
	if workload && !s.Usage.Reported {
		gap("no usage was reported")
	}
}

// describe renders evidence as one line of JSON, cut to a readable length.
func describe(ev map[string]any) string {
	if len(ev) == 0 {
		return ""
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return ""
	}
	return string(b)
}

func clip(s string) string {
	if len(s) <= maxText {
		return s
	}
	return strings.ToValidUTF8(s[:maxText], "") + "..."
}

func text(v any) string {
	s, _ := v.(string)
	return s
}

func isTrue(v any) bool {
	b, _ := v.(bool)
	return b
}

func orZero(v any) float64 {
	f, _ := number(v)
	return f
}

// number accepts what producers put in evidence as well as what a decoder
// leaves there. Values no counter can hold are refused.
func number(v any) (float64, bool) {
	var f float64
	switch v := v.(type) {
	case float64:
		f = v
	case int:
		f = float64(v)
	case int64:
		f = float64(v)
	case uint64:
		f = float64(v)
	case json.Number:
		var err error
		if f, err = v.Float64(); err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.Abs(f) > 1<<62 {
		return 0, false
	}
	return f, true
}

// texts returns the strings of a list, decoded or typed.
func texts(v any) []string {
	switch v := v.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// objects returns v as a list of objects, whether it was decoded from JSON or
// is still a producer's typed slice.
func objects(v any) []map[string]any {
	if v == nil {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		b, err := json.Marshal(v)
		if err != nil || json.Unmarshal(b, &list) != nil {
			return nil
		}
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
