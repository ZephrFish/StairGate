// Package claude is the Claude Code adapter. It uses only documented settings,
// flags and environment variables (https://code.claude.com/docs). The
// managed settings it writes are defence in depth: they reduce noise and give
// the agent early feedback, and StairGate does not depend on any of them.
package claude

import (
	"encoding/json"
	"fmt"
	"regexp"

	"stairgate/internal/adapters"
	"stairgate/internal/api"
	"stairgate/internal/skills"
	"stairgate/internal/workers"
)

const (
	DefaultVersion = "2.1.355"
	DefaultModel   = "claude-sonnet-5-6"
	managedDir     = "/etc/claude-code"
)

type Adapter struct {
	Version string
	Base    string // worker base image; empty for the default
	Extra   string // additional Dockerfile instructions, for example a language toolchain
}

var versionRE = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

func New(version, base, extra string) (*Adapter, error) {
	if version == "" {
		version = DefaultVersion
	}
	if !versionRE.MatchString(version) {
		return nil, fmt.Errorf("claude version %q: an exact release such as %s is required", version, DefaultVersion)
	}
	return &Adapter{Version: version, Base: base, Extra: extra}, nil
}

func (*Adapter) Name() string     { return "claude" }
func (*Adapter) Provider() string { return adapters.Anthropic }

// Runtime installs a pinned release after checking the manifest signature
// against Anthropic's published fingerprint and the binary against the
// manifest, as documented at https://code.claude.com/docs/en/setup.
func (a *Adapter) Runtime() workers.Runtime {
	return workers.Runtime{
		Name: "claude",
		Base: a.Base,
		Args: map[string]string{"CLAUDE_VERSION": a.Version},
		Dockerfile: `ARG CLAUDE_VERSION
USER root
RUN set -eu; \
    apt-get update -qq; apt-get install -y -qq --no-install-recommends curl gnupg >/dev/null; \
    repo=https://downloads.claude.ai/claude-code-releases/$CLAUDE_VERSION; \
    case "$(dpkg --print-architecture)" in arm64) p=linux-arm64;; amd64) p=linux-x64;; *) echo "unsupported architecture" >&2; exit 1;; esac; \
    export GNUPGHOME=$(mktemp -d); cd "$GNUPGHOME"; \
    curl -fsSL https://downloads.claude.ai/keys/claude-code.asc | gpg --batch -q --import; \
    curl -fsSLO "$repo/manifest.json"; curl -fsSLO "$repo/manifest.json.sig"; \
    gpg --batch --status-fd 1 --verify manifest.json.sig manifest.json 2>/dev/null > status; \
    grep -Eq '^\[GNUPG:\] VALIDSIG .*31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE( |$)' status; \
    python3 -c 'import json,sys; m=json.load(open("manifest.json")); assert m["version"]==sys.argv[1]; print(m["platforms"][sys.argv[2]]["checksum"]+"  claude")' "$CLAUDE_VERSION" "$p" > sum; \
    curl -fsSLO "$repo/$p/claude"; sha256sum -c sum; \
    install -m 0755 claude /usr/local/bin/claude; \
    cd /; rm -rf "$GNUPGHOME"; apt-get purge -y -qq curl gnupg >/dev/null; apt-get autoremove -y -qq >/dev/null; rm -rf /var/lib/apt/lists/*
` + a.Extra + "\n",
	}
}

func (a *Adapter) Launch(r adapters.Request) (*adapters.Launch, error) {
	model := r.Model
	if model == "" {
		model = DefaultModel
	}
	if !api.ModelAllowed(r.Policy, model) {
		return nil, fmt.Errorf("model %q is not permitted by policy %s", model, r.Policy.Profile)
	}
	settings, err := json.MarshalIndent(Settings(r.Policy, r.Interactive), "", "  ")
	if err != nil {
		return nil, err
	}
	l := &adapters.Launch{
		ManagedDir: managedDir,
		Managed: map[string][]byte{
			"managed-settings.json":             settings,
			".claude/skills/stairgate/SKILL.md": skills.StairGate,
		},
		Env: Env(r.Policy, r.WorkerToken, r.Subscription),
	}
	l.Argv = []string{"claude", "--model", model}
	if r.Interactive {
		// First-run setup with an OAuth token insists on reaching Anthropic's
		// hosts directly, which a worker cannot. There is nothing to set up.
		l.Home = map[string]string{".claude.json": `{"hasCompletedOnboarding":true}`}
		return l, nil
	}
	if r.Task == "" {
		return nil, fmt.Errorf("an unattended run needs a task")
	}
	// The task follows "--" so that it can never be read as a flag.
	l.Argv = append(l.Argv, "-p", "--output-format", "stream-json", "--verbose",
		"--permission-mode", "dontAsk", "--strict-mcp-config", "--", r.Task)
	return l, nil
}

// Env routes the model API through the gateway and disables optional traffic.
// The token is worthless outside this worker's gateway socket. In subscription
// mode it is presented as an OAuth token, so that Claude Code asks for the OAuth
// capability that the provider requires with the real one.
func Env(p *api.Effective, token string, subscription bool) map[string]string {
	tokenEnv := "ANTHROPIC_AUTH_TOKEN"
	if subscription {
		tokenEnv = "CLAUDE_CODE_OAUTH_TOKEN"
	}
	env := map[string]string{
		"ANTHROPIC_BASE_URL":              "http://" + api.WorkerProxy,
		tokenEnv:                          token,
		"CLAUDE_CODE_GZIP_REQUEST_BODIES": "0",
		// The gateway reserves the whole output allowance of every request, so
		// the client's default of 128000 would strand much of a small budget.
		"CLAUDE_CODE_MAX_OUTPUT_TOKENS":                        "32000",
		"DISABLE_AUTOUPDATER":                                  "1",
		"DISABLE_UPDATES":                                      "1",
		"CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
	}
	if !p.Telemetry {
		env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
		env["DISABLE_TELEMETRY"] = "1"
		env["DISABLE_ERROR_REPORTING"] = "1"
		env["DISABLE_FEEDBACK_COMMAND"] = "1"
		env["CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"] = "1"
	}
	return env
}

// Settings is the managed-settings.json content. Bash is allowed outright
// because the worker, not a command pattern, is the boundary.
func Settings(p *api.Effective, interactive bool) map[string]any {
	allow := []string{"Bash", "Read", "Glob", "Grep", "LSP", "Monitor", "Agent", "Skill",
		"TaskCreate", "TaskGet", "TaskList", "TaskUpdate", "TaskStop", "TodoWrite"}
	// WebSearch runs on the provider's side, where the gateway cannot see its
	// destinations. WebFetch adds nothing that an approved egress rule lacks.
	deny := []string{"WebFetch", "WebSearch", "Artifact", "RemoteTrigger", "PushNotification", "mcp__*"}
	if p.Workspace == "rw" {
		allow = append(allow, "Edit", "Write", "NotebookEdit")
	} else {
		deny = append(deny, "Edit", "Write", "NotebookEdit")
	}
	mode := "dontAsk"
	if interactive {
		mode = "default"
	}
	hook := func(onFailure string) []any {
		return []any{map[string]any{"hooks": []any{map[string]any{
			"type": "command", "command": "stairgate-worker", "args": []string{"hook"},
			"timeout": 20, "onFailure": onFailure,
		}}}}
	}
	return map[string]any{
		"permissions": map[string]any{
			"allow":                        allow,
			"deny":                         deny,
			"defaultMode":                  mode,
			"disableBypassPermissionsMode": "disable",
		},
		"disableAutoMode":                 "disable",
		"allowManagedPermissionRulesOnly": true,
		"allowManagedHooksOnly":           true,
		"allowManagedMcpServersOnly":      true,
		"allowedMcpServers":               []any{},
		"disableAgentView":                true,
		"skipWebFetchPreflight":           true,
		"cleanupPeriodDays":               1,
		"hooks": map[string]any{
			"SessionStart":  hook("continue"),
			"PreToolUse":    hook("block"),
			"PostToolUse":   hook("continue"),
			"SubagentStart": hook("continue"),
			"SubagentStop":  hook("continue"),
			"SessionEnd":    hook("continue"),
		},
	}
}

func (*Adapter) Output(line []byte) *adapters.Report {
	var m struct {
		Type      string  `json:"type"`
		Subtype   string  `json:"subtype"`
		SessionID string  `json:"session_id"`
		Version   string  `json:"claude_code_version"`
		Model     string  `json:"model"`
		IsError   bool    `json:"is_error"`
		Cost      float64 `json:"total_cost_usd"`
	}
	if json.Unmarshal(line, &m) != nil {
		return nil
	}
	switch {
	case m.Type == "system" && m.Subtype == "init":
		return &adapters.Report{AgentSession: m.SessionID, Version: m.Version, Model: m.Model}
	case m.Type == "result":
		return &adapters.Report{AgentSession: m.SessionID, Final: true, Error: m.IsError, ClientCost: m.Cost}
	}
	return nil
}
