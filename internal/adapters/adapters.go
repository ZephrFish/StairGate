// Package adapters turns an agent runtime into something the controller can
// launch. Adapters configure the agent; they enforce nothing. Every control
// that StairGate relies on holds whatever an adapter or its agent does.
package adapters

import (
	"fmt"
	"regexp"
	"strings"

	"stairgate/internal/api"
	"stairgate/internal/workers"
)

// Request is what the controller knows about one launch.
type Request struct {
	Task        string // empty in interactive mode
	Model       string
	SessionID   string // StairGate session ID
	Interactive bool
	WorkerToken string // presented to the gateway in place of a provider key
	// Subscription: the gateway holds the operator's Claude or ChatGPT plan
	// token, which the provider intends for its own applications.
	Subscription bool
	Policy       *api.Effective
}

// Launch is how to start the agent inside a worker.
type Launch struct {
	Argv       []string
	Env        map[string]string
	Managed    map[string][]byte // root-owned, read-only files under ManagedDir
	ManagedDir string
	Home       map[string]string // files for the agent's empty home directory, by relative path
}

// Report is what one line of agent output says about itself. It is
// self-reported and only ever used for display.
type Report struct {
	AgentSession string
	Version      string
	Model        string
	Final        bool
	Error        bool
	ClientCost   float64
}

// Model providers. A session uses one, and its gateway holds no credential but
// that one's.
const (
	Anthropic = "anthropic"
	OpenAI    = "openai"
)

type Adapter interface {
	Name() string
	Provider() string
	Runtime() workers.Runtime
	Launch(Request) (*Launch, error)
	Output(line []byte) *Report // nil if the line carries nothing of interest
}

// Command is an adapter for any executable registered by the operator, so new
// agent runtimes need configuration rather than code. "{task}" and "{model}"
// inside Argv elements are replaced as whole strings, never by a shell.
type Command struct {
	ID         string   `yaml:"-"`
	Base       string   `yaml:"base"`
	Dockerfile string   `yaml:"dockerfile"`
	Argv       []string `yaml:"argv"`
	// InteractiveArgv replaces Argv when there is no task.
	InteractiveArgv []string `yaml:"interactive_argv,omitempty"`
	Model           string   `yaml:"model,omitempty"`    // when the run names none
	ModelProvider   string   `yaml:"provider,omitempty"` // anthropic, the default, or openai
	// AllowSubscription lets this runtime spend the operator's plan.
	AllowSubscription bool              `yaml:"allow_subscription,omitempty"`
	Env               map[string]string `yaml:"env"`
	TokenEnv          string            `yaml:"token_env"`    // variable that receives the worker token
	BaseURLEnv        string            `yaml:"base_url_env"` // variable that receives the gateway's model URL
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// BuiltIn reports whether a runtime name belongs to an adapter of its own.
func BuiltIn(name string) bool { return name == "claude" || name == "codex" }

func (c *Command) Validate() error {
	if !nameRE.MatchString(c.ID) {
		return fmt.Errorf("runtime name %q must match %s", c.ID, nameRE)
	}
	if p := c.ModelProvider; p != "" && p != Anthropic && p != OpenAI {
		return fmt.Errorf("runtime %s: provider %q: use anthropic or openai", c.ID, p)
	}
	if len(c.Argv) == 0 {
		return fmt.Errorf("runtime %s: argv is required", c.ID)
	}
	return nil
}

func (c *Command) Name() string { return c.ID }

func (c *Command) Provider() string {
	if c.ModelProvider == "" {
		return Anthropic
	}
	return c.ModelProvider
}

func (c *Command) Runtime() workers.Runtime {
	return workers.Runtime{Name: c.ID, Base: c.Base, Dockerfile: c.Dockerfile}
}

func (c *Command) Launch(r Request) (*Launch, error) {
	if r.Subscription && c.TokenEnv != "" && !c.AllowSubscription {
		return nil, fmt.Errorf("runtime %s may not use your subscription: use an API key, or see \"Other agents\" in docs/guide.md", c.ID)
	}
	l := &Launch{Env: map[string]string{}}
	model := r.Model
	if model == "" {
		model = c.Model
	}
	argv := c.Argv
	if r.Interactive && len(c.InteractiveArgv) > 0 {
		argv = c.InteractiveArgv
	}
	rep := strings.NewReplacer("{task}", r.Task, "{model}", model)
	for _, a := range argv {
		l.Argv = append(l.Argv, rep.Replace(a))
	}
	for k, v := range c.Env {
		l.Env[k] = v
	}
	if c.TokenEnv != "" {
		l.Env[c.TokenEnv] = r.WorkerToken
	}
	if c.BaseURLEnv != "" {
		l.Env[c.BaseURLEnv] = "http://" + api.WorkerProxy
		if c.Provider() == OpenAI {
			l.Env[c.BaseURLEnv] += "/v1"
		}
	}
	return l, nil
}

func (c *Command) Output([]byte) *Report { return nil }
