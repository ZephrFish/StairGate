// Package omp describes the omp coding agent as a registered runtime. It needs
// no code of its own at run time, only an image and a command line.
package omp

import (
	_ "embed"
	"strings"

	"stairgate/internal/adapters"
)

const (
	Version      = "19.9.0"
	defaultModel = "claude-sonnet-5-6"
)

// The key that signs omp releases, from its scripts/install.sh.
//
//go:embed release.pem
var releaseKey string

// Settings that make no sense in a worker: it has no browser to sign in with,
// and it is discarded after the run.
const settings = `startup: {setupWizard: false}`

// Runtime returns the runtime to register. omp gets the worker token as an API
// key. It therefore identifies itself as omp: given a subscription token, it
// would present itself to the provider as Claude Code.
func Runtime() *adapters.Command {
	common := []string{"omp", "--offline", "--approval-mode", "yolo", "--model", "anthropic/{model}"}
	return &adapters.Command{
		ID:              "omp",
		Model:           defaultModel,
		Dockerfile:      dockerfile(),
		Argv:            append(common[:len(common):len(common)], "-p", "--no-title", "--", "{task}"),
		InteractiveArgv: common,
		Env:             map[string]string{"PI_CONFIG_FILES": "/etc/omp/config.yml"},
		TokenEnv:        "ANTHROPIC_API_KEY",
		BaseURLEnv:      "ANTHROPIC_BASE_URL",
	}
}

// dockerfile installs a pinned release after checking the signature of its
// manifest, and the binary against the manifest. The binary carries a native
// library that it unpacks into the home directory, from which a read-only worker
// cannot run code, so it is placed next to the binary here, where omp also looks.
func dockerfile() string {
	return `USER root
RUN set -eu; \
    apt-get update -qq; apt-get install -y -qq --no-install-recommends curl openssl >/dev/null; \
    case "$(dpkg --print-architecture)" in arm64) a=arm64;; amd64) a=x64;; *) echo "unsupported architecture" >&2; exit 1;; esac; \
    d=$(mktemp -d); cd "$d"; m=https://build.stencil.so/web/omp/` + Version + `/omp-build-manifest.txt; \
    printf '%b' '` + strings.ReplaceAll(strings.TrimSpace(releaseKey), "\n", `\n`) + `\n' > key.pem; \
    curl -fsSL "$m" -o manifest; curl -fsSL "$m.sig" -o signature; \
    { printf 'stencil.build-manifest.v1\n'; cat manifest; } > message; \
    openssl dgst -sha256 -verify key.pem -signature signature message; \
    grep -qx 'product omp' manifest; grep -qx 'version ` + Version + `' manifest; \
    sum=$(awk -v f="omp-linux-$a" '$1 == "file" && $5 == f {print $2}' manifest); test -n "$sum"; \
    curl -fsSL -o omp "https://github.com/can1357/oh-my-pi/releases/download/v` + Version + `/omp-linux-$a"; \
    echo "$sum  omp" | sha256sum -c -; install -m 0755 omp /usr/local/bin/omp; \
    HOME="$d" omp models >/dev/null 2>&1 || true; install -m 0755 "$d"/.omp/natives/*/*/pi_natives*.node /usr/local/bin/; \
    install -d /etc/omp; printf '%s\n' '` + settings + `' > /etc/omp/config.yml; \
    cd /; rm -rf "$d"; apt-get purge -y -qq curl >/dev/null; apt-get autoremove -y -qq >/dev/null; rm -rf /var/lib/apt/lists/*
`
}
