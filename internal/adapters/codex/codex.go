// Package codex is the Codex CLI adapter. Codex runs unmodified against a custom
// model provider, which is the gateway, and holds only the worker token. The
// configuration it gets is for convenience: StairGate does not depend on it.
package codex

import (
	"encoding/json"
	"fmt"

	"stairgate/internal/adapters"
	"stairgate/internal/api"
	"stairgate/internal/skills"
	"stairgate/internal/workers"
)

const (
	Version      = "0.180.0"
	DefaultModel = "gpt-6.2-sol"
	managedDir   = "/etc/codex"
	tokenEnv     = "STAIRGATE_MODEL_TOKEN"

	// SHA-256 of codex-package-ARCH-unknown-linux-musl.tar.gz of this version.
	sumARM64 = "bb96fb69894e0047233cb116a231cb14048c48245dd3a78cc4133925e5c580d8"
	sumAMD64 = "2cb8bcc392ab7d5a18e767bbd7350fbd88d499ada25d6ba7baaf33dc10b70cb2"
)

// config turns off what needs the internet or a ChatGPT session, and Codex's
// own sandbox, which cannot start in a worker. The worker is the boundary.
const config = `model_provider = "stairgate"
web_search = "disabled"
approval_policy = "never"
sandbox_mode = "danger-full-access"
check_for_update_on_startup = false
cli_auth_credentials_store = "ephemeral"

[analytics]
enabled = false

[feedback]
enabled = false

[history]
persistence = "none"

[features]
apps = false
plugins = false

[projects."` + api.WorkspaceDir + `"]
trust_level = "untrusted"

[model_providers.stairgate]
name = "StairGate"
base_url = "http://` + api.WorkerProxy + `/v1"
wire_api = "responses"
env_key = "` + tokenEnv + `"
`

type Adapter struct {
	Base  string // worker base image; empty for the default
	Extra string // additional Dockerfile instructions
}

func (*Adapter) Name() string     { return "codex" }
func (*Adapter) Provider() string { return adapters.OpenAI }

func (a *Adapter) Runtime() workers.Runtime {
	return workers.Runtime{Name: "codex", Base: a.Base, Dockerfile: `USER root
RUN set -eu; \
    apt-get update -qq; apt-get install -y -qq --no-install-recommends curl >/dev/null; \
    case "$(dpkg --print-architecture)" in arm64) a=aarch64 s=` + sumARM64 + `;; amd64) a=x86_64 s=` + sumAMD64 + `;; *) echo "unsupported architecture" >&2; exit 1;; esac; \
    cd /tmp; curl -fsSL -o codex.tgz "https://github.com/openai/codex/releases/download/rust-v` + Version + `/codex-package-$a-unknown-linux-musl.tar.gz"; \
    echo "$s  codex.tgz" | sha256sum -c -; \
    install -d /opt/codex; tar -xzf codex.tgz -C /opt/codex --no-same-owner --exclude=codex-resources/voice; rm codex.tgz; \
    ln -s /opt/codex/bin/codex /usr/local/bin/codex; codex --version | grep -qx 'codex-cli ` + Version + `'; \
    apt-get purge -y -qq curl >/dev/null; apt-get autoremove -y -qq >/dev/null; rm -rf /var/lib/apt/lists/*
` + a.Extra + "\n"}
}

func (a *Adapter) Launch(r adapters.Request) (*adapters.Launch, error) {
	model := r.Model
	if model == "" {
		model = DefaultModel
	}
	if !api.ModelAllowed(r.Policy, model) {
		return nil, fmt.Errorf("model %q is not permitted by policy %s", model, r.Policy.Profile)
	}
	l := &adapters.Launch{
		ManagedDir: managedDir,
		Managed:    map[string][]byte{"config.toml": []byte(config), "skills/stairgate/SKILL.md": skills.StairGate},
		Env:        map[string]string{tokenEnv: r.WorkerToken},
	}
	if r.Interactive {
		// The background server would run a copy of Codex from the home
		// directory. That gains nothing here, and a read-only worker refuses it.
		l.Argv = []string{"codex", "--no-daemon", "--model", model}
		return l, nil
	}
	if r.Task == "" {
		return nil, fmt.Errorf("an unattended run needs a task")
	}
	l.Argv = []string{"codex", "exec", "--json", "--skip-git-repo-check", "--model", model, "--", r.Task}
	return l, nil
}

func (*Adapter) Output(line []byte) *adapters.Report {
	var m struct {
		Type   string `json:"type"`
		Thread string `json:"thread_id"`
	}
	if json.Unmarshal(line, &m) != nil || m.Type != "thread.started" {
		return nil
	}
	return &adapters.Report{AgentSession: m.Thread, Version: Version}
}
