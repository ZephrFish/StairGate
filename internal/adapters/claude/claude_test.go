package claude

import (
	"slices"
	"strings"
	"testing"

	"stairgate/internal/adapters"
	"stairgate/internal/api"
)

func policy(workspace string) *api.Effective {
	return &api.Effective{Workspace: workspace, Models: [][]string{{"claude-sonnet-*"}}}
}

func TestTaskCannotBecomeAFlag(t *testing.T) {
	a, err := New("", "", "")
	if err != nil {
		t.Fatal(err)
	}
	task := "--dangerously-skip-permissions"
	l, err := a.Launch(adapters.Request{Task: task, WorkerToken: "worker-token", Policy: policy("rw")})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(l.Argv); l.Argv[n-1] != task || l.Argv[n-2] != "--" {
		t.Fatalf("task is not separated from flags: %q", l.Argv)
	}
	if l.Env["ANTHROPIC_AUTH_TOKEN"] != "worker-token" || l.Env["ANTHROPIC_BASE_URL"] != "http://"+api.WorkerProxy {
		t.Fatal("the agent is not pointed at the gateway with its worker token")
	}
}

func TestSubscriptionNeedsOptInForOtherAgents(t *testing.T) {
	r := adapters.Request{Task: "x", WorkerToken: "worker-token", Subscription: true, Policy: policy("rw")}
	a, _ := New("", "", "")
	l, err := a.Launch(r)
	if err != nil {
		t.Fatal(err)
	}
	// ANTHROPIC_AUTH_TOKEN would take precedence and drop the OAuth capability.
	if _, both := l.Env["ANTHROPIC_AUTH_TOKEN"]; both || l.Env["CLAUDE_CODE_OAUTH_TOKEN"] != "worker-token" {
		t.Fatalf("environment: %v", l.Env)
	}
	other := adapters.Command{ID: "other", Argv: []string{"x"}, TokenEnv: "KEY"}
	if _, err := other.Launch(r); err == nil {
		t.Fatal("another agent was given access to a Claude subscription")
	}
	other.AllowSubscription = true
	if l, err := other.Launch(r); err != nil || l.Env["KEY"] != "worker-token" {
		t.Fatalf("the operator's opt-in has no effect: %v", err)
	}
}

func TestLaunchRefusesModelOutsidePolicy(t *testing.T) {
	a, _ := New("", "", "")
	if _, err := a.Launch(adapters.Request{Task: "x", Model: "claude-opus-5-6", Policy: policy("rw")}); err == nil {
		t.Fatal("a model outside policy was accepted")
	}
}

func TestReadOnlyWorkspaceRemovesEditTools(t *testing.T) {
	p := Settings(policy("ro"), false)["permissions"].(map[string]any)
	if slices.Contains(p["allow"].([]string), "Edit") || !slices.Contains(p["deny"].([]string), "Write") {
		t.Fatalf("read-only settings offer edit tools: %v", p)
	}
}

func TestVersionCannotInjectIntoBuild(t *testing.T) {
	for _, v := range []string{"latest", "2.1.355; id", "2.1.355\nRUN id"} {
		if _, err := New(v, "", ""); err == nil {
			t.Errorf("version %q accepted", strings.ReplaceAll(v, "\n", `\n`))
		}
	}
}
