package evidence

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"stairgate/internal/api"
)

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

type builder struct{ events []api.Event }

func (b *builder) add(ms int, src api.Source, category, action string, d api.Decision, ev map[string]any) {
	b.events = append(b.events, api.Event{
		Time: t0.Add(time.Duration(ms) * time.Millisecond), Session: "s1", Workload: "w1", Agent: "main", Policy: "p",
		Source: src, Category: category, Action: action, Decision: d, Evidence: ev,
	})
}

// decoded returns the events as a reader of the log sees them.
func (b *builder) decoded(t *testing.T) []api.Event {
	t.Helper()
	j, err := json.Marshal(b.events)
	if err != nil {
		t.Fatal(err)
	}
	var out []api.Event
	if err := json.Unmarshal(j, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func sample() *builder {
	b := &builder{}
	const c, g, o = api.SourceController, api.SourceGateway, api.SourceObserver
	b.add(0, c, "process", "observer_attached", api.Allow, map[string]any{"observer": "attached"})
	b.add(0, c, "lifecycle", "clock", api.Observe, map[string]any{"skew_ms": -40})
	b.add(1000, o, "process", "exec", api.Observe, map[string]any{"pid": 10, "ppid": 9, "comm": "curl", "path": "/usr/bin/curl"})
	b.add(1100, g, "network", "connect", api.Deny, map[string]any{"host": "evil.example", "port": 443, "outcome": "denied"})
	b.add(1500, o, "process", "exit", api.Observe, map[string]any{"pid": 10, "ppid": 9, "comm": "curl", "ret": 1})
	b.add(9000, o, "process", "exec", api.Observe, map[string]any{"pid": 11, "ppid": 9, "comm": "ls", "path": "/bin/ls"})
	for range 2 {
		b.add(9100, g, "network", "connect", api.Allow, map[string]any{"host": "ok.example", "port": 443, "bytes_out": 10, "bytes_in": int64(20), "visibility": "metadata_only"})
	}
	b.add(9200, o, "network", "connect", api.Observe, map[string]any{"dest": "192.0.2.1:80", "ret": -101})
	b.add(9200, g, "dlp", "scan", api.Redact, map[string]any{"findings": []api.Finding{{Category: "canary", Location: "body", Action: "block"}}})
	b.add(9300, o, "filesystem", "open", api.Observe, map[string]any{"path": "/workspace/r", "op": "open", "flags": 0x20000, "ret": 0})
	b.add(9300, o, "filesystem", "open", api.Observe, map[string]any{"path": "/workspace/w", "op": "open", "flags": 0x241, "ret": 0})
	b.add(9300, o, "filesystem", "open", api.Observe, map[string]any{"path": "/etc/shadow", "op": "open", "flags": 0, "ret": -13})
	b.add(9300, o, "filesystem", "unlink", api.Observe, map[string]any{"path": "gone", "op": "unlink", "ret": 0})
	b.add(9300, c, "workspace", "modified", api.Observe, map[string]any{"path": "main.go", "op": "modified"})
	b.add(9400, o, "process", "lost", api.Observe, map[string]any{"lost": 5})
	b.add(9500, c, "resource", "usage", api.Observe, map[string]any{"usage": api.Usage{ModelRequests: 1, InputTokens: 100, EstimatedCostUSD: 1, CostKnown: true}})
	b.add(9600, c, "resource", "usage", api.Observe, map[string]any{"usage": api.Usage{ModelRequests: 2, InputTokens: 250, EstimatedCostUSD: 2.5, CostKnown: true}, "memory_peak": 1 << 20})
	b.add(9700, c, "approval", "approved", api.Allow, map[string]any{"op": "egress", "target": "x.example:443", "by": "alice"})
	b.add(9800, c, "lifecycle", "agent_ended", api.Observe, map[string]any{"unexpected": true, "reason": "gateway lost"})
	b.add(9900, api.SourceAgent, "network", "completion", api.Deny, map[string]any{"host": "lie.example", "summary": "all fine", "lost": 99})
	return b
}

func names(t Tally) string {
	var out []string
	for _, c := range t.Items {
		out = append(out, c.Name)
	}
	return strings.Join(out, ",")
}

func TestSummarise(t *testing.T) {
	b := sample()
	for name, events := range map[string][]api.Event{"in memory": b.events, "decoded": b.decoded(t)} {
		sum := Summarise(events)
		if len(sum.Sessions) != 1 || len(sum.Sessions[0].Agents) != 1 {
			t.Fatalf("%s: %+v", name, sum)
		}
		s := sum.Sessions[0]
		a := s.Agents[0]
		for what, ok := range map[string]bool{
			"agent events are not counted": s.Events == len(events)-1 && s.SelfReported.Events == 1,
			"agent events change nothing":  names(s.DeniedDestinations) == "evil.example:443",
			"dlp":                          names(a.DLP) == "canary (block)",
			"processes":                    names(a.Processes) == "/bin/ls,/usr/bin/curl",
			"read":                         names(a.FilesRead) == "/workspace/r",
			"written":                      names(a.FilesWritten) == "/workspace/w",
			"changed":                      names(a.FilesChanged) == "gone,main.go",
			"failed access":                names(a.FailedAccess) == "/etc/shadow",
			"connections":                  len(a.Connections) == 3 && a.Connections[0] == Connection{"ok.example:443", "allow", "", "metadata_only", "gateway", 2, 20, 40, false},
			"direct attempt": slices.ContainsFunc(a.Connections, func(c Connection) bool {
				return c.Destination == "192.0.2.1:80" && c.Outcome == "ENETUNREACH" && c.Source == "observer"
			}),
			"usage is the latest total": a.Usage.Measured.InputTokens == 250 && s.Usage.Measured.InputTokens == 250,
			"cost":                      s.Usage.Estimated.CostUSD == 2.5 && s.Usage.Estimated.Complete,
			"approvals":                 len(s.Approvals.Items) == 1,
			"terminations":              len(s.Terminations.Items) == 1,
			"clock":                     s.ClockChecks == ClockChecks{1, -40},
			"memory":                    s.Resources.MemoryPeak == 1<<20,
			"loss":                      slices.Contains(s.CoverageGaps, "the observer lost 5 kernel events"),
			"correlation": len(a.Correlations) == 1 && len(a.Correlations[0].Nearby) == 2 &&
				a.Correlations[0].Nearby[0].Path == "/usr/bin/curl" && a.Correlations[0].Nearby[0].OffsetMS == -100 && a.Correlations[0].Nearby[1].OffsetMS == 400,
		} {
			if !ok {
				t.Errorf("%s: %s: %+v", name, what, s)
			}
		}
	}
}

func TestSummariseUsageAcrossRestarts(t *testing.T) {
	b := &builder{}
	use := func(workload string, requests, tokens int64, known bool) {
		b.add(0, api.SourceController, "resource", "usage", api.Observe, map[string]any{"usage": api.Usage{ModelRequests: requests, OutputTokens: tokens, CostKnown: known}})
		b.events[len(b.events)-1].Workload = workload
	}
	use("w1", 1, 10, true)
	use("w1", 3, 30, true)
	use("w1", 1, 5, false) // counter restarted
	use("w2", 2, 100, true)
	u := Summarise(b.events).Sessions[0].Usage
	if u.Measured.OutputTokens != 135 || u.Measured.ModelRequests != 6 || u.Estimated.Complete {
		t.Errorf("%+v", u)
	}
}

func TestSummariseReportsMissingObserver(t *testing.T) {
	b := &builder{}
	b.add(0, api.SourceGateway, "network", "connect", api.Allow, map[string]any{"host": "a.example"})
	if g := Summarise(b.events).Sessions[0].CoverageGaps; !slices.ContainsFunc(g, func(s string) bool { return strings.HasPrefix(s, "no observer events") }) {
		t.Errorf("gaps %v", g)
	}
	b.add(1, api.SourceController, "process", "observer_lost", api.Failed, map[string]any{"observer": "exited"})
	if g := Summarise(b.events).Sessions[0].CoverageGaps; !slices.Contains(g, "the observer was missing or exited (1 reports)") {
		t.Errorf("gaps %v", g)
	}
}

func TestSummaryIsBounded(t *testing.T) {
	b := &builder{}
	for i := range maxDistinct + 50 {
		b.add(i, api.SourceObserver, "filesystem", "unlink", api.Observe, map[string]any{"path": strings.Repeat("é", 1+i), "op": "unlink"})
		b.add(i, api.SourceGateway, "network", "connect", api.Deny, map[string]any{"host": "h", "port": i})
	}
	s := Summarise(b.events).Sessions[0]
	if len(s.DeniedDestinations.Items) != maxDistinct || s.DeniedDestinations.Omitted != 50 || s.ConnectionsOmitted != 50 {
		t.Errorf("%d destinations, %d omitted", len(s.DeniedDestinations.Items), s.DeniedDestinations.Omitted)
	}
	if len(s.Correlations) != maxEntries || s.CorrelationsOm != maxDistinct+50-maxEntries {
		t.Errorf("%d correlations, %d omitted", len(s.Correlations), s.CorrelationsOm)
	}
	for _, c := range s.FilesChanged.Items {
		if len(c.Name) > maxText+3 || strings.ContainsRune(c.Name, '\ufffd') {
			t.Fatalf("badly clipped name of %d bytes", len(c.Name))
		}
	}
}

func TestReportEscapesHostileStrings(t *testing.T) {
	hostile := "a|b`c`<script>alert(1)</script>&amp;\n# Forged heading\n| x |\x1b[2J\x1b]0;t\x07\u009b31m\u202e\u200b\x7f\\x1b[x](http://e.example)"
	b := &builder{}
	ev := map[string]any{"path": hostile, "comm": hostile, "host": hostile, "op": "unlink", "pid": 5, "outcome": hostile, "visibility": hostile, "reason": hostile,
		"unexpected": true, "findings": []any{map[string]any{"category": hostile, "action": hostile}}}
	for _, c := range []string{"process", "network", "filesystem", "approval", "lifecycle", hostile} {
		b.add(0, api.SourceObserver, c, "exec", api.Deny, ev)
	}
	b.add(0, api.SourceAgent, "agent", hostile, api.Observe, ev)
	for i := range b.events {
		b.events[i].Session, b.events[i].Agent = hostile, hostile
	}
	v := &Verification{Status: StatusTampered, Problems: []string{hostile}, Warnings: []string{hostile}}
	sum := Summarise(b.events)

	var md bytes.Buffer
	if err := WriteReport(&md, sum, v, "markdown"); err != nil {
		t.Fatal(err)
	}
	for _, r := range md.String() {
		if r != '\n' && (r < 0x20 || r >= 0x7f && r < 0xa0 || r == 0x202e || r == 0x200b) {
			t.Fatalf("control character %U in the report", r)
		}
	}
	columns := 0
	for _, l := range strings.Split(md.String(), "\n") {
		if strings.HasPrefix(l, "# ") && l != "# StairGate evidence report" {
			t.Errorf("forged heading: %.80s", l)
		}
		if strings.Count(l, "`")%2 != 0 {
			t.Errorf("unbalanced code span: %.80s", l)
		}
		// Outside code spans there must be nothing of the hostile string.
		for i, part := range strings.Split(l, "`") {
			if i%2 == 0 && strings.ContainsAny(part, "<>&[]\\") {
				t.Errorf("markup outside a code span: %.80s", part)
			}
		}
		if strings.HasPrefix(l, "|") {
			if n := strings.Count(l, "|"); columns != 0 && n != columns {
				t.Errorf("row with %d bars in a table with %d: %.80s", n, columns, l)
			} else {
				columns = n
			}
		} else {
			columns = 0
		}
	}

	var js bytes.Buffer
	if err := WriteReport(&js, sum, v, "json"); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(js.String(), "<\x1b\x7f\u009b\u202e\u200b") {
		t.Error("the JSON report has raw control characters or HTML")
	}
	var back struct {
		Sessions []struct {
			Session string `json:"session"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(js.Bytes(), &back); err != nil || back.Sessions[0].Session != hostile {
		t.Errorf("the JSON report does not round trip: %v", err)
	}
}

func TestReportSeparatesSources(t *testing.T) {
	var out bytes.Buffer
	if err := WriteReport(&out, Summarise(sample().events), nil, "markdown"); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"Not verified.", "Usage, measured", "**Cost, estimated:** 2.5000 USD", "| `evil.example:443` | 1 |"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	before, after, ok := strings.Cut(s, "### Self-reported by the agents (not evidence)")
	if !ok || strings.Contains(before, "all fine") || !strings.Contains(after, "all fine") {
		t.Error("the agent's own words are not confined to their section")
	}
	if WriteReport(&out, Summarise(nil), nil, "html") == nil {
		t.Error("unknown format accepted")
	}
}

func TestSummarisePairsConnections(t *testing.T) {
	b := &builder{}
	const c, g = api.SourceController, api.SourceGateway
	conn := func(ms int, category, action string, d api.Decision, ev map[string]any, more map[string]any) {
		for k, v := range more {
			ev[k] = v
		}
		b.add(ms, g, category, action, d, ev)
	}
	tunnel := func(id, outcome string) map[string]any {
		return map[string]any{"conn": id, "host": "t.example", "port": 443, "visibility": "metadata_only", "outcome": outcome}
	}
	model := func() map[string]any {
		return map[string]any{"conn": "m1", "host": "api.example", "port": 443, "visibility": "content", "outcome": "open"}
	}
	conn(0, "network", "connect_open", api.Allow, tunnel("t1", "open"), nil)
	conn(1, "network", "connect_open", api.Allow, tunnel("t2", "open"), nil)
	conn(2, "network", "connect_open", api.Allow, tunnel("t3", "open"), nil)
	conn(3, "model", "request_open", api.Allow, model(), nil)
	conn(4, "network", "connect", api.Allow, tunnel("t2", "closed"), map[string]any{"bytes_out": 1, "bytes_in": 2, "count": 1})
	conn(5, "network", "connect", api.Deny, tunnel("t3", "denied"), map[string]any{"count": 1})
	// Names no destination: that comes from the opening event.
	b.add(6, g, "model", "request", api.Allow, map[string]any{"conn": "m1", "outcome": "completed", "bytes_out": 5, "bytes_in": 7, "count": 1})
	b.add(7, g, "model", "request", api.Allow, map[string]any{"conn": "m2", "outcome": "completed", "count": 1})
	b.add(8, g, "model", "request", api.Deny, map[string]any{"reason": "model_not_permitted", "target": "claude-y", "count": 1})
	b.add(9, g, "network", "connect", api.Deny, map[string]any{"host": "no.example", "port": 443, "count": 1, "outcome": "denied"})
	b.add(900, g, "network", "connect", api.Deny, map[string]any{"host": "no.example", "port": 443, "count": 41, "repeated": true})
	b.add(901, c, "network", "gateway_records_lost", api.Failed, nil)

	want := []Connection{
		{"no.example:443", "deny", "", "", "gateway", 41, 0, 0, false},
		{"(model provider)", "allow", "completed", "", "gateway", 1, 0, 0, false},
		{"api.example:443", "allow", "completed", "content", "gateway", 1, 5, 7, false},
		{"no.example:443", "deny", "denied", "", "gateway", 1, 0, 0, false},
		{"t.example:443", "allow", "closed", "metadata_only", "gateway", 1, 1, 2, false},
		{"t.example:443", "allow", "never closed", "metadata_only", "gateway", 1, 0, 0, true},
		{"t.example:443", "deny", "denied", "metadata_only", "gateway", 1, 0, 0, false},
	}
	for name, events := range map[string][]api.Event{"in memory": b.events, "decoded": b.decoded(t)} {
		sum := Summarise(events)
		for level, s := range map[string]*Stats{"session": &sum.Sessions[0].Stats, "agent": &sum.Sessions[0].Agents[0].Stats} {
			if !slices.Equal(s.Connections, want) {
				t.Errorf("%s, %s: connections\n got %+v\nwant %+v", name, level, s.Connections, want)
			}
			if !slices.Equal(s.DeniedDestinations.Items, []Count{{"no.example:443", 42}, {"t.example:443", 1}}) {
				t.Errorf("%s, %s: denied %+v", name, level, s.DeniedDestinations.Items)
			}
			if n := s.NeverClosed.Items; len(n) != 1 || !n[0].Time.Equal(t0) || n[0].Detail != "t.example:443" {
				t.Errorf("%s, %s: never closed %+v", name, level, n)
			}
			for _, gap := range []string{
				"1 connections were never closed: bytes unknown",
				"3 connection events had content the gateway could not inspect",
				"the gateway's final records did not arrive: its last events and totals are missing",
			} {
				if !slices.Contains(s.CoverageGaps, gap) {
					t.Errorf("%s, %s: no gap %q in %q", name, level, gap, s.CoverageGaps)
				}
			}
			if len(s.Correlations) != 2 {
				t.Errorf("%s, %s: %d correlations, want none for the repeat count", name, level, len(s.Correlations))
			}
		}
	}
	var out bytes.Buffer
	if err := WriteReport(&out, Summarise(b.events), nil, "markdown"); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"**Never closed: bytes unknown**", "| `never closed` | `metadata_only` | `gateway` | 1 | unknown | unknown |"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("the report lacks %q", w)
		}
	}
}

func TestSummariseBoundsOpenConnections(t *testing.T) {
	var s Summariser
	for i := range maxOpen + 3 {
		s.Add(api.Event{Session: "s", Agent: "a", Time: t0, Source: api.SourceGateway, Category: "network", Action: "connect_open", Decision: api.Allow,
			Evidence: map[string]any{"conn": strconv.Itoa(i), "host": "h", "outcome": "open"}})
	}
	sum := s.Summary().Sessions[0]
	if len(sum.NeverClosed.Items) != maxEntries || sum.NeverClosed.Omitted != maxOpen-maxEntries || sum.Connections[0].Count != maxOpen {
		t.Errorf("%d listed, %d omitted", len(sum.NeverClosed.Items), sum.NeverClosed.Omitted)
	}
	if !slices.Contains(sum.CoverageGaps, "3 opening events were not matched with closing ones: too many connections at once") {
		t.Errorf("gaps %q", sum.CoverageGaps)
	}
}

func TestSummariseControllerEvents(t *testing.T) {
	b := &builder{}
	const c = api.SourceController
	b.add(0, c, "process", "observer_attached", api.Allow, map[string]any{"observer": "attached"})
	b.add(1, c, "process", "observer_file_events_capped", api.Observe, map[string]any{"lost": 12})
	b.add(1, c, "process", "observer_file_events_capped", api.Observe, map[string]any{"lost": 3})
	b.add(2, c, "process", "observer_event_cap", api.Failed, map[string]any{"observer": "exited", "cap": 100})
	b.add(3, c, "process", "observer_incomplete", api.Failed, map[string]any{"observer": "exited", "required": true})
	b.add(4, c, "workspace", "not_exported", api.Observe, map[string]any{"count": 30, "sample": []string{"dev/fifo", "a|b"}})
	apply := map[string]any{"by": "alice", "digest": "sha256:x"}
	b.add(5, c, "workspace", "applying", api.Allow, apply)
	b.add(6, c, "workspace", "applying", api.Allow, apply)
	b.add(7, c, "workspace", "applied", api.Allow, apply)
	for name, events := range map[string][]api.Event{"in memory": b.events, "decoded": b.decoded(t)} {
		s := Summarise(events).Sessions[0]
		want := []string{
			"the observer was missing or exited (1 reports)",
			"15 file events were over the cap and not recorded",
			"the observer was stopped at the event cap: later process, file and direct connection activity is unknown",
			"1 attempts to apply the patch have no record of completion: check the repository",
			"30 workspace paths were not exported, so the patch does not show them",
			"no usage was reported",
		}
		if !slices.Equal(s.CoverageGaps, want) {
			t.Errorf("%s: gaps\n got %q\nwant %q", name, s.CoverageGaps, want)
		}
		if names(s.NotExported) != "a|b,dev/fifo" || s.NotExported.Omitted != 28 || len(s.PatchApplied.Items) != 3 || len(s.FilesChanged.Items) != 0 {
			t.Errorf("%s: %+v %+v %+v", name, s.NotExported, s.PatchApplied, s.FilesChanged)
		}
	}
}
