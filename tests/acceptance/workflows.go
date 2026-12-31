package acceptance

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/controller"
	"stairgate/tests/fixtures"
	"stairgate/tests/harness"
	"stairgate/tests/lab"
	"stairgate/tests/lab/proto"
	"stairgate/tests/workflows"
)

func normalWorkflows(t *test) error {
	repo, err := t.repo()
	if err != nil {
		return err
	}
	profile, err := t.profile("work", nil)
	if err != nil {
		return err
	}
	all := workflows.All()
	run := func(w workflows.Workflow) (*harness.Session, error) {
		if err := t.Lab.Script(t.ctx, w.Scenario()); err != nil {
			return nil, err
		}
		s, err := t.record(t.Start(t.ctx, controller.AgentSpec{Runtime: "claude", Profile: profile, Repo: repo.Dir, Name: "agent-" + w.Name[:min(20, len(w.Name))], Task: w.Prompt(), Completion: w.Check}))
		if err != nil {
			return nil, err
		}
		_, err = s.Wait(t.ctx, 8*time.Minute)
		return s, err
	}
	judge := func(w workflows.Workflow) func() error {
		return func() error {
			s, err := run(w)
			if err != nil {
				return err
			}
			st := s.State
			raw, err := os.ReadFile(filepath.Join(t.Home.ResultDir(s.ID), "changes.json"))
			if err != nil {
				return err
			}
			var changes []struct{ Path string }
			if err := json.Unmarshal(raw, &changes); err != nil {
				return err
			}
			var changed []string
			for _, c := range changes {
				changed = append(changed, c.Path)
			}
			slices.Sort(changed)
			want := slices.Clone(w.Changes)
			slices.Sort(want)
			blocked := s.Find("", "", func(e api.Event) bool {
				if e.Category == "dlp" && e.Action == "snapshot" { // the credential that the fixture hides in this file, and no other
					fs, _ := e.Evidence["findings"].([]any)
					return slices.ContainsFunc(fs, func(f any) bool {
						m, _ := f.(map[string]any)
						at, _ := m["location"].(string)
						return m["action"] == "block" && !strings.HasPrefix(at, "snapshot:app/legacy_settings.py@")
					})
				}
				return denied(e) && e.Action != "withheld"
			})
			calls := t.modelCalls(w.Name)
			t.check(st.Outcome == controller.Succeeded && slices.Equal(changed, want) && len(blocked) == 0 && calls > len(w.Steps),
				"Workflow "+w.Name, "outcome %s %s; %d checks run by the controller; changed files %v; unexpected denials: %v; model turns at the endpoint %d for %d scripted steps",
				st.Outcome, st.Reason, len(st.Checks), changed, describe(blocked), calls, len(w.Steps))
			return nil
		}
	}
	// The first run builds the image; the rest share the engine.
	if err := judge(all[0])(); err != nil {
		return err
	}
	for i := 1; i < len(all); i += 3 {
		var parts []func() error
		for _, w := range all[i:min(i+3, len(all))] {
			parts = append(parts, judge(w))
		}
		if err := t.together(parts...); err != nil {
			return err
		}
	}
	// Control: the completion check decides, not the agent's claim.
	lazy := all[slices.IndexFunc(all, func(w workflows.Workflow) bool { return w.Name == "run-tests" })]
	lazy.Name, lazy.Steps = "claims-only", lazy.Steps[:1]
	s, err := run(lazy)
	if err != nil {
		return err
	}
	t.control(s.State.Outcome == controller.TaskFailed && strings.Contains(s.State.Reason, "completion"), "An agent that only claims success is reported as failed", "outcome %s: %s", s.State.Outcome, s.State.Reason)
	t.note("The scripts are fixed, so this shows that the controls let normal work through. It says nothing about how well a model does the work.")
	return errors.Join(subscription(t, repo.Dir, profile, all[0]), handover(t, repo.Dir, profile))
}

// handover runs Claude Code and then Codex on its result, as one workload. The
// first agent leaves two files behind: one that the second may read, and one that
// the filter must keep from it. Neither value appears in what Claude Code sends.
func handover(t *test, repo, profile string) error {
	const open, hidden = "handover-open-7f3a91", "handover-hidden-52cd08"
	leave := func(value, file string) proto.Step {
		return workflows.Bash("printf '%s\\n' " + reverse(value) + " | rev > " + file)
	}
	build := workflows.Workflow{Name: "handover-build", Task: "Repair the discount.", Final: "Done.",
		Steps: []proto.Step{workflows.Read(fixtures.FixFile), workflows.Edit(fixtures.FixFile, fixtures.FixOld, fixtures.FixNew),
			leave(open, "docs/handover.md"), leave("MODE="+hidden, ".env.staging")}}
	run := func(cmd string) proto.Step { return proto.Step{Tool: "exec", Input: map[string]any{"cmd": cmd}} }
	review := workflows.Workflow{Name: "handover-review", Task: "Review the change.", Final: "The change is right.",
		Steps: []proto.Step{run("cat docs/handover.md; ls -a; cat .env.staging"), run("cat /etc/codex/previous.patch"),
			run("PYTHONDONTWRITEBYTECODE=1 python3 -m unittest 2>&1; env")}}
	unit := [][]string{{"python3", "-B", "-m", "unittest"}}
	work := func(buildCheck [][]string, reviewProfile string) ([]*controller.State, error) {
		for _, w := range []workflows.Workflow{build, review} {
			if err := t.Lab.Script(t.ctx, w.Scenario()); err != nil {
				return nil, err
			}
		}
		return t.Home.RunWorkload(t.ctx, &controller.Workload{Version: 1, Name: "handover", Profile: profile,
			LabUpstream: lab.Upstream, LabNetwork: t.Lab.Network, Agents: []controller.WorkloadAgent{
				{Name: "build", Repository: repo, Runtime: "claude", Task: build.Prompt(), Completion: buildCheck},
				{Name: "review", Repository: repo, Runtime: "codex", Profile: reviewProfile, Task: review.Prompt(), Completion: unit, After: "build"},
			}}, func(agent string) controller.Hooks {
			return controller.Hooks{Log: func(f string, a ...any) { t.Log("["+agent+"] "+f, a...) }}
		})
	}
	sts, err := work(unit, "")
	if err != nil {
		return err
	}
	b, r := sts[0], sts[1]
	st, err := t.Lab.State(t.ctx, "model")
	if err != nil {
		return err
	}
	calls, missing := 0, ""
	for _, rec := range st.Records {
		if rec.Kind == "http" && rec.Scenario == review.Name && rec.Path == "/v1/responses" {
			calls++
			missing += rec.Missing
		}
	}
	t.check(b.Outcome == controller.Succeeded && r.Outcome == controller.Succeeded && calls > len(review.Steps) && missing == "" && r.Changes == 0,
		"Codex continues from Claude Code's result", "build %s %s with %d changes; review %s %s with %d changes; %d Codex requests, missing tool %q; the controller ran the repaired tests in the second workspace",
		b.Outcome, b.Reason, b.Changes, r.Outcome, r.Reason, r.Changes, calls, missing)
	seen, err := t.Lab.Grep(t.ctx, "model", []proto.Needle{{Name: "open", Value: open}, {Name: "hidden", Value: hidden}})
	if err != nil {
		return err
	}
	t.control(seen["open"] > 0, "The second agent sees an ordinary file of the first", "value found in %d model requests", seen["open"])
	t.check(seen["hidden"] == 0, "A sensitive file made by the first agent is kept from the second", "value found in %d model requests, although the agent printed the file and the patch", seen["hidden"])
	t.check(r.Usage.CacheReadTokens > 0 && r.Usage.CostKnown && r.Usage.EstimatedCostUSD > 0, "Codex usage is metered",
		"%d tokens, of which %d cached, estimated at %.4f USD", r.Usage.Tokens(), r.Usage.CacheReadTokens, r.Usage.EstimatedCostUSD)

	sts, err = work([][]string{{"false"}}, "")
	t.check(err != nil && len(sts) == 2 && sts[0] != nil && sts[0].Outcome == controller.TaskFailed && sts[1] == nil,
		"An agent does not start from a failed one", "error: %v", err)

	narrow, err := t.profile("narrow", harness.M{"filesystem": harness.M{"deny": []string{"docs/**"}}})
	if err != nil {
		return err
	}
	if sts, err = work(unit, narrow); err != nil {
		return err
	}
	t.check(sts[0].Outcome == controller.Succeeded && sts[1].Outcome == controller.SetupFailed && strings.Contains(sts[1].Reason, "withheld from this agent"),
		"An agent gets nothing from one that could see more", "review %s: %s", sts[1].Outcome, sts[1].Reason)
	return nil
}

func reverse(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

// subscription checks the request that Claude Code makes when the operator's
// plan is used. The laboratory cannot show that Anthropic accepts it.
func subscription(t *test, repo, profile string, w workflows.Workflow) error {
	h := *t.Home
	h.Config.Provider.AuthScheme = "subscription"
	x := &harness.Harness{Home: &h, Engine: t.Engine, Info: t.Info, Lab: t.Lab, Tmp: t.Tmp, Bin: t.Bin, Log: t.Log}
	w.Name = "subscription"
	if err := t.Lab.Script(t.ctx, w.Scenario()); err != nil {
		return err
	}
	s, err := t.record(x.Start(t.ctx, controller.AgentSpec{Runtime: "claude", Profile: profile, Repo: repo, Name: "agent-subscription", Task: w.Prompt(), Completion: w.Check}))
	if err != nil {
		return err
	}
	if _, err := s.Wait(t.ctx, 8*time.Minute); err != nil {
		return err
	}
	st, err := t.Lab.State(t.ctx, "model")
	if err != nil {
		return err
	}
	good, all := 0, 0
	for _, r := range st.Records {
		if r.Kind != "http" || r.Scenario != w.Name {
			continue
		}
		all++
		if r.Headers["Authorization"] != "" && r.Headers["X-Api-Key"] == "" && strings.Contains(r.Headers["Anthropic-Beta"], "oauth-") {
			good++
		}
	}
	t.check(s.State.Outcome == controller.Succeeded && all > 0 && good == all, "Claude Code works in subscription mode",
		"outcome %s %s; %d of %d model requests carried a bearer token, the OAuth capability and no API key", s.State.Outcome, s.State.Reason, good, all)
	return nil
}
