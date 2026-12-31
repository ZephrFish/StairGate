// Package credentials decides which environment variables reach the agent.
package credentials

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"stairgate/internal/api"
)

// denied patterns can never be passed through, whatever policy says. They
// name credentials, or variables that change what programs load or run.
var denied = []string{
	"AWS_*", "AZURE_*", "ARM_*", "GOOGLE_*", "GCP_*", "GCLOUD_*", "CLOUDSDK_*", "OCI_*", "DIGITALOCEAN_*", "CLOUDFLARE_*", "HCLOUD_*",
	"ANTHROPIC_*", "CLAUDE_*", "OPENAI_*", "GEMINI_*", "CODEX_*", "HF_*", "HUGGING*", "STAIRGATE_*",
	"SSH_*", "GPG_*", "GNUPG*", "GIT_*", "GH_*", "GITHUB_*", "GITLAB_*", "CI_JOB_*", "VAULT_*", "OP_*", "SOPS_*",
	"DOCKER_*", "COMPOSE_*", "KUBE*", "HELM_*", "TF_*", "PULUMI_*", "NPM_*", "YARN_*", "PIP_*", "UV_*", "TWINE_*", "CARGO_REGISTR*", "BUNDLE_*",
	"*TOKEN*", "*SECRET*", "*PASSWORD*", "*PASSWD*", "*PASSPHRASE*", "*CREDENTIAL*", "*COOKIE*",
	"*_KEY", "*_KEY_*", "*APIKEY*", "*ACCESSKEY*", "*PRIVATEKEY*", "*_PAT", "*_AUTH", "AUTH_*", "*_PWD", "*_PASS",
	"*_DSN", "*DATABASE_URL", "*_CONNECTION_STRING", "*REDIS_URL", "*MONGO*_URI", "*WEBHOOK*", "PGPASS*", "PGSERVICE*", "NETRC",
	"LD_*", "DYLD_*", "GLIBC_*", "MALLOC_*", "GCONV_PATH",
	"NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "NODE_TLS_*", "BUN_*", "DENO_*",
	"PYTHON*", "PERL5*", "PERLLIB", "RUBYOPT", "RUBYLIB", "GEM_*", "JAVA_*", "_JAVA_*", "JDK_*", "MAVEN_*", "GRADLE_*",
	"GOFLAGS", "GOPROXY", "GOENV", "GOAUTH", "RUSTC*", "RUSTFLAGS", "CARGO_BUILD_*",
	"BASH_*", "ENV", "ZDOTDIR", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND", "PS4", "IFS", "CDPATH",
	"EDITOR", "VISUAL", "PAGER", "*_PAGER", "BROWSER", "LESSOPEN", "LESSCLOSE",
	"*_PROXY", "SSL_*", "CURL_*", "REQUESTS_CA_BUNDLE",
}

// reserved names are set by StairGate and define the worker.
var reserved = []string{"PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "OLDPWD", "TMPDIR", "XDG_*"}

var nameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// WorkerEnv builds the agent's whole environment, starting from nothing. host
// and image are in os.Environ form. image comes from the worker image, whose
// base the operator chose: a toolchain needs its variables, and everything else
// outranks them. extra comes from the adapter, not from policy or the
// repository, and wins. dropped lists the names of host variables withheld.
func WorkerEnv(eff *api.Effective, host, image []string, extra map[string]string) (env map[string]string, dropped []string, err error) {
	const proxy = "http://" + api.WorkerProxy
	const direct = "localhost,127.0.0.1,::1"
	own := map[string]string{
		"HOME": api.WorkerHome,
		"LANG": "C.UTF-8",
		"TERM": "xterm-256color",

		"HTTP_PROXY": proxy, "http_proxy": proxy,
		"HTTPS_PROXY": proxy, "https_proxy": proxy,
		"ALL_PROXY": proxy, "all_proxy": proxy,
		"NO_PROXY": direct, "no_proxy": direct,
	}
	env = map[string]string{}
	for _, kv := range image {
		if name, value, ok := strings.Cut(kv, "="); ok && nameRE.MatchString(name) {
			env[name] = value
		}
	}
	env["PATH"] = searchPath(env["PATH"])
	maps.Copy(env, own)
	allowed := make(map[string]bool, len(eff.Env))
	for i, name := range eff.Env {
		if !nameRE.MatchString(name) {
			return nil, nil, fmt.Errorf("environment: policy entry %d is not a variable name; list names, never values", i+1)
		}
		if pat := match(denied, name); pat != "" {
			return nil, nil, fmt.Errorf("environment: %s can never be passed to an agent (built-in rule %s)", name, pat)
		}
		if match(reserved, name) != "" {
			return nil, nil, fmt.Errorf("environment: %s is set by StairGate and cannot be passed through", name)
		}
		allowed[name] = true
	}
	for _, kv := range host {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		if allowed[name] {
			env[name] = value
		} else {
			dropped = append(dropped, name)
		}
	}
	for name, value := range extra {
		if !nameRE.MatchString(name) || strings.IndexByte(value, 0) >= 0 {
			return nil, nil, fmt.Errorf("environment: the adapter supplied an invalid variable %.40q", name)
		}
		env[name] = value
	}
	slices.Sort(dropped)
	return env, slices.Compact(dropped), nil
}

// searchPath keeps the directories of an image's PATH that the agent cannot
// write to, and adds the usual ones.
func searchPath(image string) string {
	var dirs []string
	for _, d := range strings.Split(image+":"+defaultPath, ":") {
		if !path.IsAbs(d) || path.Clean(d) != d || slices.Contains(dirs, d) {
			continue
		}
		if !slices.ContainsFunc([]string{api.WorkspaceDir, api.WorkerHome, "/tmp", "/dev/shm"}, func(own string) bool {
			return d == own || strings.HasPrefix(d, own+"/")
		}) {
			dirs = append(dirs, d)
		}
	}
	return strings.Join(dirs, ":")
}

func match(patterns []string, name string) string {
	name = strings.ToUpper(name)
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return p
		}
	}
	return ""
}
