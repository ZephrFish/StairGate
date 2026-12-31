// Package filesystem decides what enters the worker and what leaves it.
package filesystem

import (
	"path"
	"strings"
)

// Exclusion categories that do not come from Classify.
const (
	catPolicy    = "policy_deny"
	catSymlink   = "symlink"
	catSpecial   = "special_file"
	catSubmodule = "submodule"
	catContent   = "content:" // plus the category of the finding
)

const catAgentConfig = "agent_configuration"

// rule matches lower-case paths. dir is one or more consecutive directory
// components and covers everything below them. base is a path.Match pattern
// for the last component; with both set, base must sit directly in dir.
type rule struct{ dir, base, category string }

var sensitive = []rule{
	// AI provider authentication
	{".claude", ".credentials.json", "ai_credentials"},
	{"", ".claude.json", "ai_credentials"},
	{"", ".claude.json.*", "ai_credentials"},
	{".codex", "auth.json", "ai_credentials"},
	{".gemini", "oauth_creds.json", "ai_credentials"},
	{".gemini", "google_accounts.json", "ai_credentials"},
	{".config/openai", "", "ai_credentials"},
	{".config/anthropic", "", "ai_credentials"},
	{".local/share/opencode", "auth.json", "ai_credentials"},
	{".cursor", "auth.json", "ai_credentials"},
	{".cache/huggingface", "token", "ai_credentials"},
	{".huggingface", "token", "ai_credentials"},
	{"", ".aider.conf.yml", "ai_credentials"},

	// A repository must not configure the agent's own controls.
	{".claude", "settings*.json", catAgentConfig},
	{".claude/hooks", "", catAgentConfig},
	{"", ".mcp.json", catAgentConfig},

	// SSH material
	{".ssh", "", "ssh"},
	{"", "id_rsa*", "ssh"},
	{"", "id_dsa*", "ssh"},
	{"", "id_ecdsa*", "ssh"},
	{"", "id_ed25519*", "ssh"},
	{"", "id_xmss*", "ssh"},
	{"", "ssh_host_*_key*", "ssh"},
	{"", "authorized_keys", "ssh"},
	{"", "known_hosts", "ssh"},
	{"", "*.ppk", "ssh"},

	// Cloud credentials
	{".aws", "", "cloud_credentials"},
	{".azure", "", "cloud_credentials"},
	{".config/gcloud", "", "cloud_credentials"},
	{".gcloud", "", "cloud_credentials"},
	{".kube", "", "cloud_credentials"},
	{".oci", "", "cloud_credentials"},
	{".aliyun", "", "cloud_credentials"},
	{".config/doctl", "", "cloud_credentials"},
	{".config/hcloud", "", "cloud_credentials"},
	{".fly", "", "cloud_credentials"},
	{"", "kubeconfig", "cloud_credentials"},
	{"", "kubeconfig.*", "cloud_credentials"},
	{"", "*.kubeconfig", "cloud_credentials"},
	{"", ".boto", "cloud_credentials"},
	{"", ".s3cfg", "cloud_credentials"},
	{"", ".rclone.conf", "cloud_credentials"},
	{"", "rclone.conf", "cloud_credentials"},
	{"", "application_default_credentials.json", "cloud_credentials"},
	{"", "service-account*.json", "cloud_credentials"},
	{"", "service_account*.json", "cloud_credentials"},
	{"", "serviceaccount*.json", "cloud_credentials"},
	{"", "gcp-key*.json", "cloud_credentials"},
	{"", "accesskeys.csv", "cloud_credentials"},
	{"", "*_accesskeys.csv", "cloud_credentials"},

	// Package registry credentials
	{"", ".npmrc", "registry_credentials"},
	{"", ".yarnrc.yml", "registry_credentials"},
	{"", ".pypirc", "registry_credentials"},
	{"", ".netrc", "registry_credentials"},
	{"", "_netrc", "registry_credentials"},
	{".cargo", "credentials", "registry_credentials"},
	{".cargo", "credentials.toml", "registry_credentials"},
	{".docker", "", "registry_credentials"},
	{"", ".dockercfg", "registry_credentials"},
	{"", ".dockerconfigjson", "registry_credentials"},
	{".config/containers", "auth.json", "registry_credentials"},
	{".gem", "credentials", "registry_credentials"},
	{".bundle", "config", "registry_credentials"},
	{".m2", "settings*.xml", "registry_credentials"},
	{".gradle", "gradle.properties", "registry_credentials"},
	{".composer", "auth.json", "registry_credentials"},
	{".nuget", "nuget.config", "registry_credentials"},
	{".config/pip", "", "registry_credentials"},
	{"", ".condarc", "registry_credentials"},

	// Authentication caches
	{"", ".git-credentials", "auth_cache"},
	{".config/git", "credentials", "auth_cache"},
	{".config/gh", "", "auth_cache"},
	{".config/glab-cli", "", "auth_cache"},
	{".config/hub", "", "auth_cache"},
	{".gnupg", "", "auth_cache"},
	{".password-store", "", "auth_cache"},
	{".terraform.d", "credentials.tfrc.json", "auth_cache"},
	{"", ".vault-token", "auth_cache"},
	{"", ".pgpass", "auth_cache"},
	{"", "pgpass.conf", "auth_cache"},
	{"", ".my.cnf", "auth_cache"},
	{"", ".mylogin.cnf", "auth_cache"},
	{"", ".htpasswd", "auth_cache"},
	{"", "krb5cc_*", "auth_cache"},
	{"", "*.keytab", "auth_cache"},
	{"", "*.kdb", "auth_cache"},
	{"", "*.kdbx", "auth_cache"},
	{".local/share/keyrings", "", "auth_cache"},
	{"library/keychains", "", "auth_cache"},
	{"", "*.keychain", "auth_cache"},
	{"", "*.keychain-db", "auth_cache"},
	{".config/op", "", "auth_cache"},

	// Browser profiles
	{".mozilla", "", "browser_profile"},
	{".config/google-chrome", "", "browser_profile"},
	{".config/chromium", "", "browser_profile"},
	{".config/microsoft-edge", "", "browser_profile"},
	{".config/bravesoftware", "", "browser_profile"},
	{".config/vivaldi", "", "browser_profile"},
	{".config/opera", "", "browser_profile"},
	{"library/application support/google/chrome", "", "browser_profile"},
	{"library/application support/chromium", "", "browser_profile"},
	{"library/application support/firefox", "", "browser_profile"},
	{"library/application support/microsoft edge", "", "browser_profile"},
	{"library/application support/bravesoftware", "", "browser_profile"},
	{"library/application support/arc", "", "browser_profile"},
	{"library/safari", "", "browser_profile"},
	{"library/cookies", "", "browser_profile"},
	{"appdata/local/google/chrome", "", "browser_profile"},
	{"", "cookies.sqlite", "browser_profile"},
	{"", "logins.json", "browser_profile"},
	{"", "key4.db", "browser_profile"},
	{"", "login data", "browser_profile"},
	{"", "cookies.binarycookies", "browser_profile"},

	// Shell and client history
	{"", ".*_history", "shell_history"},
	{"", ".*history", "shell_history"},
	{"", "fish_history", "shell_history"},
	{".zsh_sessions", "", "shell_history"},
	{".bash_sessions", "", "shell_history"},
	{"", ".lesshst", "shell_history"},
	{"", ".viminfo", "shell_history"},
	{"", "consolehost_history.txt", "shell_history"},

	// Infrastructure state
	{"", "*.tfstate", "infrastructure_state"},
	{"", "*.tfstate.*", "infrastructure_state"},
	{"", "*.tfvars", "infrastructure_state"},
	{"", "*.tfvars.json", "infrastructure_state"},
	{"", "*.tfplan", "infrastructure_state"},
	{".terraform", "", "infrastructure_state"},
	{".pulumi", "", "infrastructure_state"},
	{"", ".terraformrc", "infrastructure_state"},
	{"", "terraform.rc", "infrastructure_state"},

	// Production configuration
	{"", "*.prod.env", "production_config"},
	{"", "*.production.env", "production_config"},
	{"", "prod.env", "production_config"},
	{"", "production.env", "production_config"},
	{"config", "production.*", "production_config"},
	{"config", "production-*", "production_config"},
	{"config", "prod.*", "production_config"},
	{"config", "secrets.*", "production_config"},
	{"config", "credentials.*", "production_config"},
	{"config/production", "", "production_config"},
	{"config/prod", "", "production_config"},
	{"config/credentials", "", "production_config"},
	{"", "appsettings.production.json", "production_config"},
	{"", "appsettings.prod.json", "production_config"},
	{"", "application-prod*.yml", "production_config"},
	{"", "application-prod*.yaml", "production_config"},
	{"", "application-prod*.properties", "production_config"},
	{"", "secrets.yml", "production_config"},
	{"", "secrets.yaml", "production_config"},
	{"", "secrets.json", "production_config"},
	{"", "secrets.toml", "production_config"},
	{"", "credentials.json", "production_config"},
	{"", "wp-config.php", "production_config"},

	// Private keys and certificates
	{"", "*.pem", "private_key"},
	{"", "*.key", "private_key"},
	{"", "*.p12", "private_key"},
	{"", "*.pfx", "private_key"},
	{"", "*.p8", "private_key"},
	{"", "*.pk8", "private_key"},
	{"", "*.pvk", "private_key"},
	{"", "*.jks", "private_key"},
	{"", "*.jceks", "private_key"},
	{"", "*.keystore", "private_key"},
	{"", "*.bcfks", "private_key"},
	{"", "*.agekey", "private_key"},

	// Environment files; envTemplate is checked first
	{"", ".env", "environment_file"},
	{"", ".env.*", "environment_file"},
	{"", ".env-*", "environment_file"},
	{"", ".env_*", "environment_file"},
	{"", "*.env", "environment_file"},
	{"", ".envrc", "environment_file"},
	{"", ".envrc.*", "environment_file"},
	{"", ".dev.vars", "environment_file"},
}

// deferred lists files that run later, outside the sandbox, when a person or
// a tool touches the repository.
var deferred = []rule{
	// Git
	{".githooks", "", ""}, {".husky", "", ""}, {".git-hooks", "", ""},
	{"", ".pre-commit-config.yaml", ""}, {"", ".pre-commit-config.yml", ""}, {"", ".pre-commit-hooks.yaml", ""},
	{"", "lefthook.*", ""}, {"", ".lefthook.*", ""}, {"", ".huskyrc*", ""}, {"", ".lintstagedrc*", ""},
	{"", ".gitattributes", ""}, {"", ".gitmodules", ""}, {"", ".gitconfig", ""}, {"", ".lfsconfig", ""},

	// Continuous integration
	{".github/workflows", "", ""}, {".github/actions", "", ""}, {"", "action.yml", ""}, {"", "action.yaml", ""},
	{"", ".gitlab-ci.yml", ""}, {"", "*.gitlab-ci.yml", ""}, {".gitlab/ci", "", ""}, {".circleci", "", ""}, {".buildkite", "", ""},
	{"", "jenkinsfile", ""}, {"", "jenkinsfile.*", ""}, {"", "*.jenkinsfile", ""},
	{"", "buildspec*.yml", ""}, {"", "buildspec*.yaml", ""},
	{"", "azure-pipelines*.yml", ""}, {"", "azure-pipelines*.yaml", ""}, {"", "bitbucket-pipelines.yml", ""},
	{"", ".travis.yml", ""}, {"", ".drone.yml", ""}, {"", "cloudbuild.yaml", ""}, {"", "cloudbuild.yml", ""},
	{".woodpecker", "", ""}, {"", ".woodpecker.y*ml", ""}, {".forgejo/workflows", "", ""}, {".gitea/workflows", "", ""},

	// Editors and development environments
	{".vscode", "", ""}, {"", "*.code-workspace", ""}, {".idea", "", ""}, {".run", "", ""}, {".zed", "", ""}, {".fleet", "", ""},
	{".devcontainer", "", ""}, {"", ".devcontainer.json", ""},
	{"", ".exrc", ""}, {"", ".nvimrc", ""}, {"", ".nvim.lua", ""}, {"", ".vimrc", ""}, {"", ".lvimrc", ""}, {"", ".dir-locals.el", ""},
	{"", ".stairgate.yaml", ""}, // the repository's own policy layer
	{"", ".envrc", ""}, {"", ".mise.toml", ""}, {"", ".mise.*.toml", ""}, {"", "mise.toml", ""}, {"", "mise.*.toml", ""}, {".mise", "", ""}, {".config/mise", "", ""},
	{"", ".tool-versions", ""}, {"", "flake.nix", ""}, {"", "shell.nix", ""}, {"", "devenv.nix", ""},
	{"", "eslint.config.*", ""}, {"", ".eslintrc*", ""},

	// Package managers and build tools
	{"", "package.json", ""}, {"", ".npmrc", ""}, {"", ".yarnrc", ""}, {"", ".yarnrc.yml", ""}, {".yarn", "", ""},
	{"", ".pnpmfile.cjs", ""}, {"", ".pnpmfile.mjs", ""}, {"", "pnpm-workspace.yaml", ""}, {"", "bunfig.toml", ""}, {"", "binding.gyp", ""},
	{"", "makefile", ""}, {"", "makefile.*", ""}, {"", "gnumakefile", ""}, {"", "*.mk", ""}, {"", "cmakelists.txt", ""}, {"", "*.cmake", ""}, {"", "cmakepresets.json", ""},
	{"", "justfile", ""}, {"", ".justfile", ""}, {"", "*.just", ""}, {"", "taskfile*.y*ml", ""},
	{"", "setup.py", ""}, {"", "setup.cfg", ""}, {"", "pyproject.toml", ""}, {"", "conftest.py", ""}, {"", "noxfile.py", ""}, {"", "tox.ini", ""},
	{"", "sitecustomize.py", ""}, {"", "usercustomize.py", ""}, {"", "*.pth", ""},
	{"", "build.rs", ""}, {".cargo", "config.toml", ""}, {".cargo", "config", ""}, {"", "rust-toolchain*", ""},
	{"", "rakefile", ""}, {"", "gemfile", ""}, {"", "*.gemspec", ""}, {"", "composer.json", ""},
	{"", "*.gradle", ""}, {"", "*.gradle.kts", ""}, {"", "gradlew*", ""}, {"gradle/wrapper", "", ""}, {"", "gradle.properties", ""},
	{"", "pom.xml", ""}, {"", "mvnw*", ""}, {".mvn", "", ""}, {"", "build.sbt", ""}, {"", "build.zig", ""},
	{"", ".bazelrc", ""}, {"", "build.bazel", ""}, {"", "workspace.bazel", ""}, {"", "module.bazel", ""},

	// Agent configuration and instructions
	{".claude", "", ""}, {"", ".mcp.json", ""}, {"", "claude.md", ""}, {"", "claude.local.md", ""}, {"", "agents.md", ""}, {"", "agents.override.md", ""},
	{".cursor", "", ""}, {"", ".cursorrules", ""}, {".codex", "", ""}, {".gemini", "", ""}, {"", "gemini.md", ""}, {".agents", "", ""},
	{".windsurf", "", ""}, {"", ".windsurfrules", ""}, {".clinerules", "", ""}, {"", ".clinerules", ""}, {"", ".aider.conf.yml", ""}, {".opencode", "", ""}, {"", "opencode.json*", ""},
	{".github", "copilot-instructions.md", ""}, {".github/instructions", "", ""},
}

// Classify reports whether the path is of a kind that often holds secrets or
// steers the agent, whatever its content. Letter case is ignored.
func Classify(p string) (category string, sensitive_ bool) {
	p = normalise(p)
	base := path.Base(p)
	template := strings.Contains(base, ".env") &&
		(strings.HasSuffix(base, ".example") || strings.HasSuffix(base, ".sample") || strings.HasSuffix(base, ".template"))
	for _, r := range sensitive {
		if r.match(p, base) && !(template && r.category == "environment_file") {
			return r.category, true
		}
	}
	return "", false
}

// Deferred reports whether the file executes later outside the sandbox, when
// a person or a tool opens, builds, commits or pushes the repository.
func Deferred(p string) bool {
	p = normalise(p)
	base := path.Base(p)
	for _, r := range deferred {
		if r.match(p, base) {
			return true
		}
	}
	return false
}

func normalise(p string) string {
	return strings.ToLower(strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(p, `\`, "/")), "/"))
}

func (r rule) match(p, base string) bool {
	if r.base != "" {
		if ok, _ := path.Match(r.base, base); !ok {
			return false
		}
		if r.dir == "" {
			return true
		}
		d := path.Dir(p)
		return d == r.dir || strings.HasSuffix(d, "/"+r.dir)
	}
	// The directory itself matches too, in case a file or symlink has its name.
	return strings.Contains("/"+p+"/", "/"+r.dir+"/")
}
