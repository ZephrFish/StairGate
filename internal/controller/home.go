// Package controller runs workloads. It is the only component that holds the
// provider credential at rest, decides approvals and writes evidence, and it
// runs on the host, outside every environment an agent can reach.
//
// One supervisor process owns each session. There is no daemon: a lock file
// held for the life of the supervisor is what makes a session live, so a crash
// is visible to the next command, which then cleans up (see Reconcile).
package controller

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"stairgate/internal/adapters"
	"stairgate/internal/adapters/claude"
	"stairgate/internal/adapters/codex"
	"stairgate/internal/api"
	"stairgate/internal/approvals"
	"stairgate/internal/policy"
	"stairgate/internal/workers"
)

//go:embed prices.yaml
var defaultPrices []byte

// Home is the controller's state directory. Nothing in it is ever mounted
// into, copied to or named in a container.
type Home struct {
	Dir      string
	ID       string // labels every engine object, so that homes never touch each other's
	Config   Config
	Registry Registry
}

type Config struct {
	Engine struct {
		Profile string `yaml:"profile"` // Colima profile owned by StairGate
		Host    string `yaml:"host"`    // explicit Docker host, for example ssh://worker@proxmox-vm; overrides Profile
		CPUs    int    `yaml:"cpus"`
		Memory  int    `yaml:"memory_gib"`
		Disk    int    `yaml:"disk_gib"`
	} `yaml:"engine"`
	Provider      Provider              `yaml:"provider"` // Anthropic, or a gateway that speaks its format
	OpenAI        Provider              `yaml:"openai"`
	ClaudeVersion string                `yaml:"claude_version"`
	Prices        map[string]api.Price  `yaml:"prices"`
	Credentials   map[string]Credential `yaml:"credentials"`
	RetentionDays int                   `yaml:"retention_days"`
}

// Provider is where model requests go and how they are authenticated.
type Provider struct {
	Upstream       string `yaml:"upstream"`
	AuthScheme     string `yaml:"auth_scheme"`
	CredentialEnv  string `yaml:"credential_env"`
	CredentialFile string `yaml:"credential_file"`
}

// Credential is a temporary, pre-production credential the operator may grant.
// The value is read from the controller's environment at launch. An agent that
// is granted one can see it.
type Credential struct {
	From string `yaml:"from"` // controller environment variable
	As   string `yaml:"as"`   // worker environment variable
}

// Registry lets repositories and agent runtimes be added by configuration.
type Registry struct {
	Repositories map[string]Repository        `yaml:"repositories"`
	Runtimes     map[string]*adapters.Command `yaml:"runtimes"`
}

type Repository struct {
	Path       string `yaml:"path"`
	Profile    string `yaml:"profile"`
	Runtime    string `yaml:"runtime"`
	Base       string `yaml:"base"`       // worker base image with the project's toolchain
	Dockerfile string `yaml:"dockerfile"` // extra image instructions
}

const defaultConfig = `# StairGate controller configuration. This file holds no secrets.
engine:
  profile: stairgate   # dedicated Colima VM, created by "stairgate engine start"
  # host: ssh://worker@linux-vm   # or an existing Docker engine; never the user's own context
  cpus: 6
  memory_gib: 8
  disk_gib: 60
provider:
  upstream: https://api.anthropic.com
  # x-api-key:    an Anthropic API key, read from STAIRGATE_ANTHROPIC_API_KEY
  # subscription: your own Claude plan; "stairgate login claude" sets this up
  # bearer:       an LLM gateway, read from STAIRGATE_ANTHROPIC_API_KEY
  auth_scheme: x-api-key
  # credential_env: OTHER_VARIABLE
  # credential_file: /path/outside/any/repository   # must be mode 0600
openai:                 # used by Codex
  # chatgpt: your own ChatGPT plan, after "stairgate login chatgpt"
  # api-key: an OpenAI API key, read from STAIRGATE_OPENAI_API_KEY
  auth_scheme: chatgpt
retention_days: 90
`

const defaultGlobal = `# Global policy: the most trusted layer an operator controls. Later layers can only tighten it.
version: 1
kind: global
name: global
allow_production: false
limits:
  max_agents: 4
  min_free_disk: 10GB
`

// Dir returns the state directory: $STAIRGATE_HOME or ~/.stairgate.
func Dir() (string, error) {
	if d := os.Getenv("STAIRGATE_HOME"); d != "" {
		return filepath.Abs(d)
	}
	h, err := os.UserHomeDir()
	return filepath.Join(h, ".stairgate"), err
}

// Init creates the state directory. Existing files are left alone.
func Init(dir string) (created []string, err error) {
	for _, d := range []string{"", "policy", "keys", "approvals", "evidence", "results", "run", "docker", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	for name, body := range map[string]string{
		"config.yaml":        defaultConfig,
		"registry.yaml":      "repositories: {}\nruntimes: {}\n",
		"policy/global.yaml": defaultGlobal,
		"docker/config.json": "{}\n",
		"id":                 api.NewID("")[:16] + "\n",
	} {
		p := filepath.Join(dir, name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		_, werr := f.WriteString(body)
		if err := errors.Join(werr, f.Close()); err != nil {
			return nil, err
		}
		created = append(created, p)
	}
	return created, nil
}

// OpenHome loads and validates the controller's configuration.
func OpenHome(dir string) (*Home, error) {
	st, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s does not exist: run stairgate setup", dir)
	}
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is accessible to other users: chmod 700 it", dir)
	}
	id, err := os.ReadFile(filepath.Join(dir, "id"))
	if err != nil {
		return nil, fmt.Errorf("%w (stairgate init restores missing files)", err)
	}
	h := &Home{Dir: dir, ID: strings.TrimSpace(string(id))}
	if len(h.ID) != 16 || strings.Trim(h.ID, "0123456789abcdef") != "" {
		return nil, fmt.Errorf("%s is damaged", filepath.Join(dir, "id"))
	}
	if err := strictYAML(filepath.Join(dir, "config.yaml"), &h.Config); err != nil {
		return nil, err
	}
	if err := strictYAML(filepath.Join(dir, "registry.yaml"), &h.Registry); err != nil {
		return nil, err
	}
	for id, c := range h.Registry.Runtimes {
		c.ID = id
		if err := c.Validate(); err != nil {
			return nil, err
		}
	}
	c := &h.Config
	if c.Engine.Profile == "" {
		c.Engine.Profile = "stairgate"
	}
	if c.Engine.Profile == "default" {
		return nil, errors.New("engine.profile must be a profile dedicated to StairGate, not default")
	}
	if c.Provider.Upstream == "" {
		c.Provider.Upstream = "https://api.anthropic.com"
	}
	if !strings.HasPrefix(c.Provider.Upstream, "https://") {
		return nil, errors.New("provider.upstream must be https")
	}
	env := "STAIRGATE_ANTHROPIC_API_KEY"
	switch c.Provider.AuthScheme {
	case "":
		c.Provider.AuthScheme = "x-api-key"
	case "x-api-key", "bearer":
	case authSubscription:
		// A plan token is good for the whole account, so it goes to its issuer only.
		if strings.TrimSuffix(c.Provider.Upstream, "/") != "https://api.anthropic.com" {
			return nil, errors.New("provider.auth_scheme subscription needs provider.upstream https://api.anthropic.com")
		}
		env = "STAIRGATE_CLAUDE_OAUTH_TOKEN"
	default:
		return nil, fmt.Errorf("provider.auth_scheme %q: use x-api-key, subscription or bearer", c.Provider.AuthScheme)
	}
	if c.Provider.CredentialEnv == "" {
		c.Provider.CredentialEnv = env
	}
	if err := c.OpenAI.openAIDefaults(); err != nil {
		return nil, err
	}
	prices := map[string]api.Price{}
	if err := yaml.Unmarshal(defaultPrices, &prices); err != nil {
		return nil, err
	}
	for k, v := range c.Prices {
		prices[k] = v
	}
	c.Prices = prices
	return h, nil
}

func strictYAML(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func (h *Home) path(parts ...string) string {
	return filepath.Join(append([]string{h.Dir}, parts...)...)
}

func (h *Home) EvidenceDir(session string) string { return h.path("evidence", session) }
func (h *Home) ResultDir(session string) string   { return h.path("results", session) }
func (h *Home) KeyPath() string                   { return h.path("keys", "evidence.key") }

func (h *Home) Approvals() (*approvals.Store, error) { return approvals.Open(h.path("approvals")) }

// RegisterRuntime adds an agent runtime that needs no code of its own.
func (h *Home) RegisterRuntime(name, base string, argv []string) error {
	return h.AddRuntime(&adapters.Command{ID: name, Base: base, Argv: argv})
}

// AddRuntime registers c, replacing any runtime of the same name.
func (h *Home) AddRuntime(c *adapters.Command) error {
	if adapters.BuiltIn(c.ID) { // one registered before the name was taken is ignored
		return fmt.Errorf("runtime name %q is built in", c.ID)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if h.Registry.Runtimes == nil {
		h.Registry.Runtimes = map[string]*adapters.Command{}
	}
	h.Registry.Runtimes[c.ID] = c
	return h.SaveRegistry()
}

// SaveRegistry replaces registry.yaml atomically.
func (h *Home) SaveRegistry() error {
	b, err := yaml.Marshal(h.Registry)
	if err != nil {
		return err
	}
	return writeAtomic(h.path("registry.yaml"), b)
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // 0600
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		os.Remove(f.Name())
		return err
	}
	return os.Rename(f.Name(), path)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'))
}

const (
	authSubscription = "subscription"
	authChatGPT      = "chatgpt"

	chatgptUpstream = "https://chatgpt.com/backend-api/codex"
	openaiUpstream  = "https://api.openai.com/v1"
)

func (p *Provider) openAIDefaults() error {
	own := openaiUpstream
	switch p.AuthScheme {
	case "", authChatGPT:
		p.AuthScheme, own = authChatGPT, chatgptUpstream
		if p.CredentialEnv != "" || p.CredentialFile != "" {
			return errors.New("openai.auth_scheme chatgpt uses the login made by stairgate login chatgpt: remove credential_env and credential_file")
		}
	case "api-key":
	default:
		return fmt.Errorf("openai.auth_scheme %q: use chatgpt or api-key", p.AuthScheme)
	}
	if p.Upstream == "" {
		p.Upstream = own
	}
	if !strings.HasPrefix(p.Upstream, "https://") {
		return errors.New("openai.upstream must be https")
	}
	// A plan token is good for the whole account, so it goes to its issuer only.
	if p.AuthScheme == authChatGPT && strings.TrimSuffix(p.Upstream, "/") != chatgptUpstream {
		return errors.New("openai.auth_scheme chatgpt needs openai.upstream " + chatgptUpstream)
	}
	if p.CredentialEnv == "" {
		p.CredentialEnv = "STAIRGATE_OPENAI_API_KEY"
	}
	return nil
}

func (h *Home) provider(name string) Provider {
	if name == adapters.OpenAI {
		return h.Config.OpenAI
	}
	return h.Config.Provider
}

// AuthScheme names how requests to a provider are authenticated.
func (h *Home) AuthScheme(provider string) string { return h.provider(provider).AuthScheme }

// Subscription reports whether requests to a provider use the operator's plan.
func (h *Home) Subscription(provider string) bool {
	s := h.provider(provider).AuthScheme
	return s == authSubscription || s == authChatGPT
}

// ProviderCredential reads a provider's secret and, for a ChatGPT plan, the
// account it belongs to. It should last until the given time. An empty result
// is an error: a run must not start with an agent that cannot work. So is one of
// the wrong kind, which the provider would refuse, or bill to another account.
func (h *Home) ProviderCredential(ctx context.Context, provider string, until time.Time) (secret, account string, err error) {
	p := h.provider(provider)
	if p.AuthScheme == authChatGPT {
		l, err := h.chatgptToken(ctx, until)
		if err != nil {
			return "", "", err
		}
		return l.token, l.account, nil
	}
	s, err := p.readCredential()
	switch {
	case err != nil:
		return "", "", err
	case provider == adapters.OpenAI && strings.HasPrefix(s, "sk-ant-"):
		return "", "", errors.New("the OpenAI credential is an Anthropic one")
	case provider == adapters.OpenAI && !strings.HasPrefix(s, "sk-") && p.Upstream == openaiUpstream:
		return "", "", errors.New("the OpenAI credential is not an API key: use one, or set openai.auth_scheme: chatgpt")
	case p.AuthScheme == authSubscription && strings.HasPrefix(s, "sk-ant-api"):
		return "", "", errors.New("the provider credential is an API key, but provider.auth_scheme is subscription: use the token from claude setup-token, or set auth_scheme: x-api-key")
	case p.AuthScheme != authSubscription && strings.HasPrefix(s, "sk-ant-oat"):
		return "", "", errors.New("the provider credential is a Claude subscription token: set provider.auth_scheme: subscription in config.yaml")
	}
	return s, "", nil
}

func (p Provider) readCredential() (string, error) {
	if p.CredentialFile != "" {
		st, err := os.Stat(p.CredentialFile)
		if err != nil {
			return "", err
		}
		if st.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%s must be mode 0600", p.CredentialFile)
		}
		b, err := os.ReadFile(p.CredentialFile)
		if err != nil {
			return "", err
		}
		if s := strings.TrimSpace(string(b)); s != "" {
			return s, nil
		}
		return "", fmt.Errorf("%s is empty", p.CredentialFile)
	}
	if s := strings.TrimSpace(os.Getenv(p.CredentialEnv)); s != "" {
		return s, nil
	}
	return "", fmt.Errorf("no provider credential: set %s or a credential_file", p.CredentialEnv)
}

// Adapter resolves a runtime name for a repository.
func (h *Home) Adapter(runtime string, repo Repository) (adapters.Adapter, error) {
	if runtime == "" || runtime == "claude" {
		return claude.New(h.Config.ClaudeVersion, repo.Base, repo.Dockerfile)
	}
	if runtime == "codex" {
		return &codex.Adapter{Base: repo.Base, Extra: repo.Dockerfile}, nil
	}
	c, ok := h.Registry.Runtimes[runtime]
	if !ok {
		return nil, fmt.Errorf("unknown runtime %q: register it with stairgate register runtime", runtime)
	}
	in := *c // the project's toolchain, with the runtime installed on top
	if repo.Base != "" {
		in.Base = repo.Base
	}
	if repo.Dockerfile != "" {
		in.Dockerfile += "\n" + repo.Dockerfile
	}
	return &in, nil
}

// EngineHost is the Docker endpoint StairGate uses. The user's Docker context
// and DOCKER_HOST are deliberately ignored.
func (h *Home) EngineHost() (string, error) {
	if h.Config.Engine.Host != "" {
		return h.Config.Engine.Host, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return "unix://" + filepath.Join(home, ".colima", h.Config.Engine.Profile, "docker.sock"), nil
}

func (h *Home) Engine(ctx context.Context) (*workers.Engine, error) {
	host, err := h.EngineHost()
	if err != nil {
		return nil, err
	}
	e, err := workers.Connect(ctx, host, h.path("docker"))
	if err != nil {
		return nil, fmt.Errorf("engine %s: %w (stairgate engine start creates the dedicated VM)", host, err)
	}
	e.Owner = h.ID
	return e, nil
}

// StartEngine creates or starts the dedicated VM. It leaves the user's Docker
// context, SSH configuration and other Colima profiles untouched.
func (h *Home) StartEngine(ctx context.Context, log io.Writer) error {
	e := h.Config.Engine
	if e.Host != "" {
		return errors.New("engine.host is set: that engine is managed elsewhere")
	}
	n := func(v, d int) string {
		if v <= 0 {
			v = d
		}
		return fmt.Sprint(v)
	}
	return runLogged(ctx, log, "colima", "start", "-p", e.Profile, "--activate=false", "--ssh-config=false",
		"--ssh-agent=false", "--mount", "none", "--vm-type", "vz", "--runtime", "docker",
		"--cpus", n(e.CPUs, 6), "--memory", n(e.Memory, 8), "--disk", n(e.Disk, 60))
}

func (h *Home) StopEngine(ctx context.Context, log io.Writer) error {
	if h.Config.Engine.Host != "" {
		return errors.New("engine.host is set: that engine is managed elsewhere")
	}
	return runLogged(ctx, log, "colima", "stop", "-p", h.Config.Engine.Profile)
}

func runLogged(ctx context.Context, log io.Writer, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout, c.Stderr = log, log
	return c.Run()
}

// PolicyRequest names the documents to merge for one agent.
type PolicyRequest struct {
	Profile    string
	Repo       string // directory; .stairgate.yaml there is the repository layer
	Workstream string // file
	Agent      string // file
}

// Policy merges the layers in their fixed order. The repository's own file is
// safe to honour although the repository is untrusted, because no layer after
// the global one can loosen anything.
func (h *Home) Policy(r PolicyRequest) (*api.Effective, []policy.Step, error) {
	global, err := policy.Load(h.path("policy", "global.yaml"))
	if err != nil {
		return nil, nil, err
	}
	if r.Profile == "" {
		r.Profile = "development"
	}
	prof, err := policy.Builtin(r.Profile)
	if err != nil {
		if prof, err = h.customProfile(r.Profile, err); err != nil {
			return nil, nil, err
		}
	}
	docs := []*policy.Document{global, prof}
	if r.Repo != "" {
		p := filepath.Join(r.Repo, ".stairgate.yaml")
		switch st, err := os.Lstat(p); {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, nil, err
		case !st.Mode().IsRegular():
			return nil, nil, fmt.Errorf("%s is not a regular file", p)
		default:
			d, err := policy.Load(p)
			if err != nil {
				return nil, nil, err
			}
			docs = append(docs, d)
		}
	}
	for _, p := range []string{r.Workstream, r.Agent} {
		if p == "" {
			continue
		}
		d, err := policy.Load(p)
		if err != nil {
			return nil, nil, err
		}
		docs = append(docs, d)
	}
	return policy.Merge(docs)
}

// reachesProvider reports whether an egress rule or grant opens a tunnel to
// a model provider. Providers are only ever reachable through the relay.
func (h *Home) reachesProvider(eff *api.Effective, g []api.Grant) bool {
	for _, upstream := range []string{h.Config.Provider.Upstream, h.Config.OpenAI.Upstream, chatgptUpstream, openaiUpstream} {
		u, err := url.Parse(upstream)
		if err != nil {
			return true
		}
		ports := []int{80, 443}
		if p, err := strconv.Atoi(u.Port()); err == nil {
			ports = append(ports, p)
		}
		for _, port := range ports {
			if ok, _, _ := api.EgressAllowed(eff, g, time.Now(), u.Hostname(), port); ok {
				return true
			}
		}
	}
	return false
}

func (h *Home) customProfile(name string, builtinErr error) (*policy.Document, error) {
	if name != filepath.Base(name) || strings.HasPrefix(name, ".") {
		return nil, builtinErr
	}
	p := h.path("policy", name+".yaml")
	if _, err := os.Stat(p); err != nil {
		return nil, builtinErr
	}
	return policy.Load(p)
}

// RemoveResults deletes a finished session's results and state.
func (h *Home) RemoveResults(session string) error {
	st, err := h.Session(session)
	if err != nil {
		return err
	}
	if st.Phase != Done {
		return fmt.Errorf("%s has not ended", session)
	}
	return errors.Join(os.RemoveAll(h.ResultDir(session)), os.Remove(h.statePath(session)), os.RemoveAll(h.path("run", session+".lock")))
}
