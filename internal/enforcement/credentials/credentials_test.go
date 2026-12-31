package credentials

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"stairgate/internal/api"
)

func TestWorkerEnv(t *testing.T) {
	marker := "value-" + "that-must-not-leak"
	host := []string{"PATH=/host/bin", "HOME=/Users/x", "NODE_ENV=test", "TZ=UTC=x", "MY_TOKEN=" + marker, "AWS_PROFILE=" + marker, "http_proxy=" + marker, "=C:=x", "broken"}
	env, dropped, err := WorkerEnv(&api.Effective{Env: []string{"NODE_ENV", "TZ", "UNSET_THING"}}, host, nil, map[string]string{"ANTHROPIC_BASE_URL": "http://" + api.WorkerProxy, "TERM": "dumb"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"AWS_PROFILE", "HOME", "MY_TOKEN", "PATH", "http_proxy"}; !slices.Equal(dropped, want) {
		t.Errorf("dropped %q", dropped)
	}
	proxy := "http://" + api.WorkerProxy
	want := map[string]string{
		"PATH": env["PATH"], "HOME": api.WorkerHome, "LANG": "C.UTF-8", "TERM": "dumb", "NODE_ENV": "test", "TZ": "UTC=x", "ANTHROPIC_BASE_URL": proxy,
		"HTTP_PROXY": proxy, "http_proxy": proxy, "HTTPS_PROXY": proxy, "https_proxy": proxy, "ALL_PROXY": proxy, "all_proxy": proxy,
		"NO_PROXY": env["NO_PROXY"], "no_proxy": env["NO_PROXY"],
	}
	if !maps.Equal(env, want) {
		t.Errorf("env %q", env)
	}
	if strings.Contains(env["PATH"], "host") || !strings.Contains(env["NO_PROXY"], "127.0.0.1") {
		t.Errorf("env %q", env)
	}
}

func TestHardDeny(t *testing.T) {
	for _, name := range []string{
		"AWS_REGION", "aws_profile", "ANTHROPIC_API_KEY", "CLAUDE_CODE_X", "SSH_AUTH_SOCK", "GITHUB_TOKEN", "MY_TOKEN", "APP_SECRET_NAME", "DB_PASSWORD", "PGPASSWORD",
		"DOCKER_HOST", "KUBECONFIG", "LD_PRELOAD", "ld_library_path", "NODE_OPTIONS", "GIT_SSH_COMMAND", "BASH_ENV", "PYTHONSTARTUP", "STRIPE_KEY", "DATABASE_URL",
		"HTTP_PROXY", "no_proxy", "PATH", "HOME", "ENV", "STAIRGATE_SESSION",
	} {
		if _, _, err := WorkerEnv(&api.Effective{Env: []string{name}}, nil, nil, nil); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, name := range []string{"NODE_ENV", "CI", "TZ", "LC_ALL", "TERM", "GOPRIVATE", "KEYBOARD", "MONKEY"} {
		if _, _, err := WorkerEnv(&api.Effective{Env: []string{name}}, nil, nil, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestErrorsNeverContainValues(t *testing.T) {
	value := "super" + "secret"
	_, _, err := WorkerEnv(&api.Effective{Env: []string{"NAME=" + value}}, nil, nil, nil)
	if err == nil || strings.Contains(err.Error(), value) {
		t.Errorf("%v", err)
	}
	_, _, err = WorkerEnv(&api.Effective{}, nil, nil, map[string]string{"X": value + "\x00"})
	if err == nil || strings.Contains(err.Error(), value) {
		t.Errorf("%v", err)
	}
}

// A toolchain image must work, and must not loosen anything.
func TestImageEnv(t *testing.T) {
	image := []string{"PATH=/go/bin:/usr/local/go/bin:/usr/bin:bin:/workspace/bin:/home/agent/bin:/tmp:/a/../b:", "RUSTUP_HOME=/usr/local/rustup",
		"HTTPS_PROXY=http://elsewhere", "HOME=/root", "MODEL=image", "bad name=x", "broken"}
	env, _, err := WorkerEnv(&api.Effective{Env: []string{"RUSTUP_HOME"}}, []string{"PATH=/host/bin", "RUSTUP_HOME=/host"}, image, map[string]string{"MODEL": "adapter"})
	if err != nil {
		t.Fatal(err)
	}
	if want := "/go/bin:/usr/local/go/bin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/bin"; env["PATH"] != want {
		t.Errorf("PATH %q", env["PATH"])
	}
	if env["RUSTUP_HOME"] != "/host" || env["MODEL"] != "adapter" || env["HOME"] != api.WorkerHome || env["HTTPS_PROXY"] != "http://"+api.WorkerProxy || env["bad name"] != "" {
		t.Errorf("env %q", env)
	}
}
