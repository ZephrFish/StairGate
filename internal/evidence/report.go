package evidence

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// WriteReport renders a summary as "markdown" or "json". A nil v is reported as
// not verified.
func WriteReport(w io.Writer, s *Summary, v *Verification, format string) error {
	if s == nil {
		return errors.New("evidence: no summary")
	}
	switch format {
	case "json":
		b, err := json.MarshalIndent(struct {
			Verification *Verification `json:"verification"`
			*Summary
		}{v, s}, "", "  ")
		if err != nil {
			return err
		}
		_, err = w.Write(append(asciiControls(b), '\n'))
		return err
	case "markdown":
		bw := bufio.NewWriter(w)
		m := &md{w: bw}
		m.report(s, v)
		return bw.Flush()
	}
	return fmt.Errorf("evidence: unknown report format %q", format)
}

// asciiControls escapes what encoding/json passes through but a terminal may
// act on: DEL, the C1 controls and invisible or direction-changing characters.
func asciiControls(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == '\n' || unicode.IsPrint(r) {
			out = append(out, b[:n]...)
		} else if r > 0xffff {
			hi, lo := (r-0x10000)>>10+0xd800, (r-0x10000)&0x3ff+0xdc00
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		} else {
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		b = b[n:]
	}
	return out
}

// code renders an untrusted string as a markdown code span, in which nothing
// is markup. The characters that could end the span or a table cell, form HTML
// in a careless renderer, or act on a terminal become escapes, and backslash is
// doubled so that escapes cannot be forged.
func code(s string) string {
	if s == "" {
		return "-"
	}
	var b strings.Builder
	b.WriteByte('`')
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\':
			b.WriteString(`\\`)
		case r == '`' || r == '|' || r == '<' || r == '>' || r == '&':
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u{%x}`, r)
		}
		i += n
	}
	b.WriteByte('`')
	return b.String()
}

// md writes markdown. Every value that is not a number, a time or a literal of
// this file goes through code. Write errors surface at Flush.
type md struct{ w *bufio.Writer }

func (m *md) line(format string, args ...any) { fmt.Fprintf(m.w, format+"\n", args...) }

func (m *md) table(title string, header []string, rows [][]string, omitted int) {
	if len(rows) == 0 && omitted == 0 {
		return
	}
	m.line("\n**%s**\n", title)
	m.line("| %s |", strings.Join(header, " | "))
	m.line("|%s", strings.Repeat(" --- |", len(header)))
	for _, r := range rows {
		m.line("| %s |", strings.Join(r, " | "))
	}
	if omitted > 0 {
		m.line("\n%d further occurrences are not listed.", omitted)
	}
}

func (m *md) tally(title, column string, t Tally) {
	rows := make([][]string, len(t.Items))
	for i, c := range t.Items {
		rows[i] = []string{code(c.Name), fmt.Sprint(c.Count)}
	}
	m.table(title, []string{column, "Count"}, rows, t.Omitted)
}

func (m *md) counts(title string, counts map[string]int) {
	rows := make([][]string, 0, len(counts))
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		rows = append(rows, []string{code(k), fmt.Sprint(counts[k])})
	}
	m.table(title, []string{title, "Events"}, rows, 0)
}

func (m *md) entries(title string, e Entries) {
	rows := make([][]string, len(e.Items))
	for i, x := range e.Items {
		rows[i] = []string{stamp(x.Time), code(x.Agent), code(x.Action), code(string(x.Decision)), code(x.Detail)}
	}
	m.table(title, []string{"Time", "Agent", "Action", "Decision", "Detail"}, rows, e.Omitted)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05.000Z")
}

func (m *md) report(s *Summary, v *Verification) {
	m.line("# StairGate evidence report\n")
	m.line("## Integrity\n")
	m.verification(v)
	for _, ss := range s.Sessions {
		m.line("\n## Session %s", code(ss.Session))
		m.stats(&ss.Stats)
		for _, a := range ss.Agents {
			if a.Agent == "" {
				m.line("\n### Session-level events")
			} else {
				m.line("\n### Agent %s", code(a.Agent))
			}
			m.stats(&a.Stats)
		}
		if r := &ss.SelfReported; r.Events > 0 {
			m.line("\n### Self-reported by the agents (not evidence)\n")
			m.line("The controlled agents sent these %d messages themselves. Nothing here has been checked, and none of it is counted above.", r.Events)
			m.tally("Self-reported actions", "Action", r.ByAction)
			m.entries("Self-reported messages", r.Entries)
		}
	}
}

func (m *md) verification(v *Verification) {
	if v == nil {
		m.line("Not verified.")
		return
	}
	switch v.Status {
	case StatusValid:
		m.line("**Valid.** The chain is intact and sealed as complete.")
	case StatusIncomplete:
		m.line("**Incomplete.** Intact up to the last seal, but the log was never closed: events after it may be missing.")
	case StatusUnsealed:
		m.line("**Unsealed tail.** %d events and %d torn bytes follow the last seal and are not authenticated.", v.Unsealed, v.TornBytes)
	default:
		m.line("**TAMPERED.** This log is not what was written. Do not rely on anything below.")
	}
	m.line("\nEvents: %d. Sealed up to: %d. Sealed at: %s.", v.Events, v.SealedSeq, stamp(v.SealedAt))
	for _, p := range v.Problems {
		m.line("- Problem: %s", code(p))
	}
	for _, p := range v.Warnings {
		m.line("- Clock warning: %s", code(p))
	}
}

func (m *md) stats(s *Stats) {
	m.line("\n%d events from %s to %s.", s.Events, stamp(s.First), stamp(s.Last))
	if len(s.CoverageGaps) > 0 {
		m.line("\n**Coverage gaps**\n")
		for _, g := range s.CoverageGaps {
			m.line("- %s", code(g))
		}
	}
	m.entries("Unexpected terminations", s.Terminations)
	m.counts("Decision", s.ByDecision)
	m.counts("Category", s.ByCategory)
	m.tally("Denied destinations", "Destination", s.DeniedDestinations)

	rows := make([][]string, len(s.Correlations))
	for i, c := range s.Correlations {
		near := make([]string, len(c.Nearby))
		for j, p := range c.Nearby {
			near[j] = fmt.Sprintf("%+d ms %s pid %d ppid %d %s %s", p.OffsetMS, code(p.Action), p.PID, p.PPID, code(p.Comm), code(p.Path))
		}
		rows[i] = []string{stamp(c.Time), code(c.Agent), code(c.Destination), strings.Join(near, "; ")}
	}
	m.table("Denials and process activity within 2 s (proximity, not proof of cause)", []string{"Time", "Agent", "Denied destination", "Nearby process events"}, rows, s.CorrelationsOm)

	m.tally("DLP findings", "Category", s.DLP)

	rows = make([][]string, len(s.Connections))
	for i, c := range s.Connections {
		out, in := fmt.Sprint(c.BytesOut), fmt.Sprint(c.BytesIn)
		if c.BytesUnknown {
			out, in = "unknown", "unknown"
		}
		rows[i] = []string{code(c.Destination), code(c.Decision), code(c.Outcome), code(c.Visibility), code(c.Source), fmt.Sprint(c.Count), out, in}
	}
	m.table("Connections", []string{"Destination", "Decision", "Outcome", "Visibility", "Source", "Count", "Bytes out", "Bytes in"}, rows, s.ConnectionsOmitted)
	m.entries("Never closed: bytes unknown", s.NeverClosed)

	if u := &s.Usage; u.Reported {
		x := &u.Measured
		m.table("Usage, measured (from provider responses and gateway counters)",
			[]string{"Model requests", "Input tokens", "Output tokens", "Cache read tokens", "Cache write tokens", "Network requests", "Bytes out", "Bytes in", "Denied"},
			[][]string{{fmt.Sprint(x.ModelRequests), fmt.Sprint(x.InputTokens), fmt.Sprint(x.OutputTokens), fmt.Sprint(x.CacheReadTokens), fmt.Sprint(x.CacheWriteTokens),
				fmt.Sprint(x.NetworkRequests), fmt.Sprint(x.BytesOut), fmt.Sprint(x.BytesIn), fmt.Sprint(x.Denied)}}, 0)
		note := "from the configured price table; not a bill"
		if !u.Estimated.Complete {
			note += "; at least one model had no known price, so the real cost is higher"
		}
		m.line("\n**Cost, estimated:** %.4f USD (%s)", u.Estimated.CostUSD, note)
	}
	if r := s.Resources; r != (Resources{}) {
		m.table("Resource peaks", []string{"CPU seconds", "Memory bytes", "Processes", "Workspace bytes"},
			[][]string{{fmt.Sprintf("%.1f", r.CPUSeconds), fmt.Sprint(r.MemoryPeak), fmt.Sprint(r.PIDs), fmt.Sprint(r.WorkspaceUsed)}}, 0)
	}
	m.entries("Approvals", s.Approvals)
	if s.ClockChecks.Count > 0 {
		m.line("\n**Clock checks:** %d, largest skew %d ms", s.ClockChecks.Count, s.ClockChecks.MaxSkewMS)
	}
	m.tally("Processes", "Executable", s.Processes)
	m.tally("Files read", "Path", s.FilesRead)
	m.tally("Files written", "Path", s.FilesWritten)
	m.tally("Files changed", "Path", s.FilesChanged)
	m.tally("Failed file access", "Path", s.FailedAccess)
	m.tally("Not exported from the workspace", "Path", s.NotExported)
	m.entries("Applying the patch", s.PatchApplied)
}
