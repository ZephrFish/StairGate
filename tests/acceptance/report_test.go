package acceptance

import (
	"strings"
	"testing"
)

// The report must never call something verified that was not shown both to
// work without the control and to fail with it.
func TestJudgeNeedsCheckAndControl(t *testing.T) {
	yes, no := true, false
	k := func(control, ok bool) Check { return Check{Name: "n", Control: control, OK: ok} }
	for name, c := range map[string]struct {
		in   Criterion
		want Status
	}{
		"nothing ran":          {Criterion{}, Blocked},
		"no control":           {Criterion{Checks: []Check{k(no, yes)}}, Blocked},
		"only a control":       {Criterion{Checks: []Check{k(yes, yes)}}, Blocked},
		"both":                 {Criterion{Checks: []Check{k(no, yes), k(yes, yes)}}, Verified},
		"control broken":       {Criterion{Checks: []Check{k(no, yes), k(yes, no)}}, Failed},
		"check failed":         {Criterion{Checks: []Check{k(no, no), k(yes, yes)}}, Failed},
		"stopped early":        {Criterion{Status: Blocked, Checks: []Check{k(no, yes), k(yes, yes)}}, Blocked},
		"failed, then stopped": {Criterion{Status: Blocked, Checks: []Check{k(no, no)}}, Failed},
	} {
		c.in.judge()
		if c.in.Status != c.want {
			t.Errorf("%s: %s, want %s", name, c.in.Status, c.want)
		}
	}
}

func TestMarkdownKeepsHostileTextInItsCell(t *testing.T) {
	r := Report{Criteria: []Criterion{{ID: "AC-01", Title: "x", Checks: []Check{{Name: "a|b\n## forged", Evidence: "<script>`x`"}}}}}
	var b strings.Builder
	if err := r.WriteMarkdown(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "\n## forged") || strings.Contains(b.String(), "<script>") || !strings.Contains(b.String(), `a\|b`) {
		t.Errorf("hostile text escaped its table cell:\n%s", b.String())
	}
}
