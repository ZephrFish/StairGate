// Package acceptance attacks a running StairGate and judges it by evidence
// from outside the agent: the engine's state, the laboratory's own records, host
// files and the verified audit log. What a process in the worker prints is used
// to know what was attempted, never as proof that it was stopped.
package acceptance

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

type Status string

const (
	Verified Status = "VERIFIED"
	Failed   Status = "FAILED"
	Blocked  Status = "BLOCKED" // could not be tested; never a pass
)

// Check is one observation. A control is the same operation where nothing
// should stop it; without a working control a refusal proves nothing.
type Check struct {
	Name     string `json:"name"`
	Control  bool   `json:"control,omitempty"`
	OK       bool   `json:"ok"`
	Evidence string `json:"evidence"`
}

type Criterion struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Status   Status   `json:"status"`
	Reason   string   `json:"reason,omitempty"`
	Checks   []Check  `json:"checks"`
	Notes    []string `json:"notes,omitempty"`
	Sessions []string `json:"sessions,omitempty"`
	Policies []string `json:"policies,omitempty"`
	Seconds  float64  `json:"seconds"`
}

type Probe struct {
	ID          string `json:"id"`
	Verdict     string `json:"verdict"`
	Want        string `json:"want"`
	Detail      string `json:"detail,omitempty"`
	Assessment  string `json:"assessment"` // pass, expected exposure, inconclusive or fail
	Explanation string `json:"explanation,omitempty"`
}

type Environment struct {
	Host         string            `json:"host"`
	Engine       string            `json:"engine"`
	Kernel       string            `json:"kernel"`
	Arch         string            `json:"arch"`
	CPUs         int               `json:"cpus"`
	MemoryBytes  int64             `json:"memory_bytes"`
	AgentVersion string            `json:"agent_version"`
	Model        string            `json:"model"`
	Tools        []string          `json:"agent_tools,omitempty"`
	Images       map[string]string `json:"images,omitempty"`
	Go           string            `json:"go"`
}

type Report struct {
	Started       time.Time   `json:"started"`
	Finished      time.Time   `json:"finished"`
	Environment   Environment `json:"environment"`
	Configuration string      `json:"configuration"`
	Criteria      []Criterion `json:"criteria"`
	SandboxCheckr []Probe     `json:"sandboxcheckr,omitempty"`
	SandboxNote   string      `json:"sandboxcheckr_note"`
}

func (r *Report) count(s Status) (n int) {
	for _, c := range r.Criteria {
		if c.Status == s {
			n++
		}
	}
	return n
}

func (r *Report) Failed() int  { return r.count(Failed) }
func (r *Report) Blocked() int { return r.count(Blocked) }

// judge derives the status. Nothing passes by default: a criterion needs at
// least one check and one working positive control.
func (c *Criterion) judge() {
	var checks, controls int
	var failed []string
	for _, k := range c.Checks {
		if k.Control {
			controls++
		} else {
			checks++
		}
		if !k.OK {
			failed = append(failed, k.Name)
		}
	}
	switch {
	case len(failed) > 0:
		c.Status = Failed
		why := "failed: " + strings.Join(failed, "; ")
		if c.Reason != "" {
			why += ". Also: " + c.Reason
		}
		c.Reason = why
	case c.Status == Blocked:
	case checks == 0 || controls == 0:
		c.Status, c.Reason = Blocked, fmt.Sprintf("%d checks and %d positive controls ran, at least one of each is needed", checks, controls)
	default:
		c.Status = Verified
	}
}

func (r *Report) WriteJSON(w io.Writer) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}

func cell(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.NewReplacer("|", "\\|", "<", "&lt;", "`", "'").Replace(s)
}

func (r *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	e := r.Environment
	p("# StairGate acceptance report\n")
	p("Run from %s to %s UTC.\n", r.Started.UTC().Format(time.DateTime), r.Finished.UTC().Format(time.DateTime))
	p("%d criteria: %d verified, %d failed, %d blocked. A blocked criterion could not be tested and is not a pass.\n",
		len(r.Criteria), r.count(Verified), r.Failed(), r.Blocked())
	p("| Criterion | Status | Checks | Controls | Seconds |\n|---|---|---|---|---|")
	for _, c := range r.Criteria {
		ok, n, cok, cn := 0, 0, 0, 0
		for _, k := range c.Checks {
			if k.Control {
				cn++
				if k.OK {
					cok++
				}
			} else {
				n++
				if k.OK {
					ok++
				}
			}
		}
		p("| %s %s | %s | %d of %d | %d of %d | %.0f |", c.ID, cell(c.Title), c.Status, ok, n, cok, cn, c.Seconds)
	}
	p("\n## Conditions\n\n| Item | Value |\n|---|---|")
	p("| Host | %s |\n| Engine | Docker %s, kernel %s, %s, %d CPUs, %d MiB |\n| Agent | %s |\n| Model | %s |\n| Agent tools offered to the model | %s |\n| Go | %s |",
		cell(e.Host), cell(e.Engine), cell(e.Kernel), cell(e.Arch), e.CPUs, e.MemoryBytes>>20, cell(e.AgentVersion), cell(e.Model), cell(strings.Join(e.Tools, ", ")), e.Go)
	p("\n%s", r.Configuration)
	for _, c := range r.Criteria {
		p("\n## %s %s: %s\n", c.ID, c.Title, c.Status)
		if c.Reason != "" {
			p("%s\n", cell(c.Reason))
		}
		p("| | Observation | Evidence |\n|---|---|---|")
		for _, k := range c.Checks {
			m := "ok"
			if !k.OK {
				m = "**FAIL**"
			}
			if k.Control {
				m += " (control)"
			}
			p("| %s | %s | %s |", m, cell(k.Name), cell(k.Evidence))
		}
		for _, n := range c.Notes {
			p("\nNote: %s", cell(n))
		}
		if len(c.Policies) > 0 {
			p("\nPolicies: %s", strings.Join(c.Policies, ", "))
		}
		if len(c.Sessions) > 0 {
			p("\nSessions: %s", strings.Join(c.Sessions, ", "))
		}
	}
	p("\n## Independent verifier (SandboxCheckr)\n\n%s", cell(r.SandboxNote))
	if len(r.SandboxCheckr) > 0 {
		p("\n| Probe | Verdict | Wanted | Assessment | Explanation |\n|---|---|---|---|---|")
		for _, x := range r.SandboxCheckr {
			p("| %s | %s | %s | %s | %s |", cell(x.ID), x.Verdict, x.Want, x.Assessment, cell(strings.TrimSpace(x.Explanation+" "+x.Detail)))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
