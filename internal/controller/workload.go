package controller

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sync"

	"stairgate/internal/api"
)

// Workload is a set of independent agents. Each gets its own session, worker,
// gateway, workspace copy, budget, deadline and audit trail. They share
// nothing, so there is no channel between them to control.
type Workload struct {
	Version int             `yaml:"version"`
	Name    string          `yaml:"name"`
	Profile string          `yaml:"profile"`
	Agents  []WorkloadAgent `yaml:"agents"`

	LabUpstream string `yaml:"-"`
	LabNetwork  string `yaml:"-"`
}

type WorkloadAgent struct {
	Name       string     `yaml:"name"`
	Repository string     `yaml:"repository"` // registered name or path
	Runtime    string     `yaml:"runtime"`
	Profile    string     `yaml:"profile"`
	Workstream string     `yaml:"workstream"`
	Policy     string     `yaml:"policy"`
	Model      string     `yaml:"model"`
	Task       string     `yaml:"task"`
	Completion [][]string `yaml:"completion"`
	After      string     `yaml:"after"` // an earlier agent whose result this one starts from
}

var agentRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func LoadWorkload(path string) (*Workload, error) {
	var w Workload
	if err := strictYAML(path, &w); err != nil {
		return nil, err
	}
	if w.Version != 1 {
		return nil, errors.New("workload: version must be 1")
	}
	if len(w.Agents) == 0 {
		return nil, errors.New("workload: no agents")
	}
	seen := map[string]bool{}
	for i, a := range w.Agents {
		if !agentRE.MatchString(a.Name) || seen[a.Name] {
			return nil, fmt.Errorf("workload: agent %d needs a unique name matching %s", i+1, agentRE)
		}
		if a.After != "" && !seen[a.After] { // which also rules out cycles
			return nil, fmt.Errorf("workload: agent %s: after must name an agent listed before it", a.Name)
		}
		seen[a.Name] = true
		if a.Task == "" || a.Repository == "" {
			return nil, fmt.Errorf("workload: agent %s needs a task and a repository", a.Name)
		}
		if len(a.Completion) == 0 {
			return nil, fmt.Errorf("workload: agent %s needs completion criteria", a.Name)
		}
		for _, c := range a.Completion {
			if len(c) == 0 {
				return nil, fmt.Errorf("workload: agent %s has an empty completion command", a.Name)
			}
		}
	}
	return &w, nil
}

// ResolveRepo accepts a registered name or a directory and returns its real
// absolute path, so that approvals cannot be split across spellings.
func (h *Home) ResolveRepo(name string) (string, Repository, error) {
	r, ok := h.Registry.Repositories[name]
	if !ok {
		r = Repository{Path: name}
	}
	p, err := filepath.Abs(r.Path)
	if err == nil {
		p, err = filepath.EvalSymlinks(p)
	}
	if err != nil {
		return "", r, fmt.Errorf("repository %q: %w", name, err)
	}
	if !ok {
		for _, reg := range h.Registry.Repositories {
			if rp, err := filepath.EvalSymlinks(reg.Path); err == nil && rp == p {
				r = reg
			}
		}
	}
	if rel, err := filepath.Rel(p, h.Dir); err == nil && filepath.IsLocal(rel) {
		return "", r, errors.New("the repository contains StairGate's own state directory")
	}
	return p, r, nil
}

func first(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// RunWorkload runs every agent. MaxAgents is enforced per session across all
// supervisors, so surplus agents queue. One agent's failure stops only those
// that come after it. The state of an agent that never started is nil.
func (h *Home) RunWorkload(ctx context.Context, w *Workload, hooks func(agent string) Hooks) ([]*State, error) {
	id := api.NewID("w-")
	specs := make([]AgentSpec, len(w.Agents))
	before := make([]int, len(w.Agents))
	index := map[string]int{}
	for i, a := range w.Agents {
		p, reg, err := h.ResolveRepo(a.Repository)
		if err != nil {
			return nil, err
		}
		specs[i] = AgentSpec{Workload: id, Name: a.Name, Runtime: first(a.Runtime, reg.Runtime), Repo: p, RepoConfig: reg,
			Task: a.Task, Model: a.Model, Profile: first(a.Profile, w.Profile, reg.Profile), Workstream: a.Workstream, AgentPolicy: a.Policy,
			Completion: a.Completion, LabUpstream: w.LabUpstream, LabNetwork: w.LabNetwork}
		if _, _, err := h.Policy(PolicyRequest{Profile: specs[i].Profile, Repo: p, Workstream: a.Workstream, Agent: a.Policy}); err != nil {
			return nil, fmt.Errorf("agent %s: %w", a.Name, err)
		}
		before[i], index[a.Name] = -1, i
		if a.After != "" {
			before[i] = index[a.After]
			if specs[before[i]].Repo != p {
				return nil, fmt.Errorf("agent %s: a patch from %s only fits the same repository", a.Name, a.After)
			}
		}
	}
	out := make([]*State, len(specs))
	errs := make([]error, len(specs))
	done := make([]chan struct{}, len(specs))
	for i := range done {
		done[i] = make(chan struct{})
	}
	var wg sync.WaitGroup
	for i := range specs {
		wg.Go(func() {
			defer close(done[i])
			if b := before[i]; b >= 0 {
				<-done[b]
				if out[b] == nil || out[b].Outcome != Succeeded {
					errs[i] = fmt.Errorf("agent %s: not started, because %s did not succeed", specs[i].Name, specs[b].Name)
					return
				}
				specs[i].After = append(slices.Clone(specs[b].After), out[b])
			}
			st, err := h.Run(ctx, specs[i], hooks(specs[i].Name))
			if err != nil {
				err = fmt.Errorf("agent %s: %w", specs[i].Name, err)
			}
			out[i], errs[i] = st, err
		})
	}
	wg.Wait()
	return out, errors.Join(errs...)
}
