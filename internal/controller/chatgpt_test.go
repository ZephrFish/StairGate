package controller

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"stairgate/internal/adapters"
	"stairgate/internal/api"
)

func syntheticJWT(life time.Duration) string {
	b, _ := json.Marshal(map[string]any{"exp": time.Now().Add(life).Unix()})
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".synthetic"
}

func authFile(mode, token string) string {
	return fmt.Sprintf(`{"auth_mode":%q,"tokens":{"access_token":%q,"refresh_token":"synthetic-refresh","account_id":"acc-1"}}`, mode, token)
}

// fakeCodex stands for the host's Codex. Its app server saves the login in
// refreshed, if that is not empty, and counts how often it ran.
func fakeCodex(t *testing.T, h *Home, login, refreshed string) (runs func() int) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(h.chatgptDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
[ -z "$OPENAI_API_KEY$CODEX_ACCESS_TOKEN" ] || exit 9
case "$*" in *app-server*) ;; *) exit 8;; esac
echo run >> "` + dir + `/runs"
while read -r line; do case "$line" in *account/read*refreshToken*)
  [ -s "` + dir + `/new" ] && cat "` + dir + `/new" > "$CODEX_HOME/auth.json"
  echo '{"id":2,"error":{"message":"unrelated"}}';; esac; done
`
	for path, body := range map[string]string{dir + "/codex": script, dir + "/new": refreshed, filepath.Join(h.chatgptDir(), "auth.json"): login} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir+"/codex", 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("OPENAI_API_KEY", "synthetic-billed-key")
	t.Setenv("CODEX_ACCESS_TOKEN", "synthetic-other-login")
	return func() int {
		b, _ := os.ReadFile(dir + "/runs")
		return strings.Count(string(b), "run")
	}
}

func TestChatGPTToken(t *testing.T) {
	long, short, dead := syntheticJWT(48*time.Hour), syntheticJWT(time.Hour), syntheticJWT(-time.Hour)
	for name, c := range map[string]struct {
		login, refreshed, want string
		runs                   int
	}{
		"lasts long enough":           {authFile("chatgpt", long), "", long, 0},
		"refreshed":                   {authFile("chatgpt", short), authFile("chatgpt", long), long, 1},
		"short but still good":        {authFile("chatgpt", short), "", short, 1},
		"expired and not refreshed":   {authFile("chatgpt", dead), "", "", 1},
		"API key in place of a login": {authFile("apikey", long), "", "", 0},
		"damaged":                     {`{"tokens":"synthetic-refresh`, "", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			h, err := openWith(t, "")
			if err != nil {
				t.Fatal(err)
			}
			runs := fakeCodex(t, h, c.login, c.refreshed)
			got, account, err := h.ProviderCredential(context.Background(), adapters.OpenAI, time.Now().Add(8*time.Hour))
			if got != c.want || (err == nil) != (c.want != "") || err == nil && account != "acc-1" {
				t.Errorf("got the right token: %v, error %v", got == c.want, err)
			}
			if err != nil && strings.Contains(err.Error(), "synthetic") {
				t.Error("the error shows the login")
			}
			if runs() != c.runs {
				t.Errorf("Codex ran %d times", runs())
			}
		})
	}
}

// Two agents that start together must not both spend the refresh token.
func TestChatGPTLoginIsRefreshedOnce(t *testing.T) {
	h, err := openWith(t, "")
	if err != nil {
		t.Fatal(err)
	}
	runs := fakeCodex(t, h, authFile("chatgpt", syntheticJWT(time.Hour)), authFile("chatgpt", syntheticJWT(48*time.Hour)))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, _, err := h.ProviderCredential(context.Background(), adapters.OpenAI, time.Now().Add(8*time.Hour)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if runs() != 1 {
		t.Errorf("Codex ran %d times", runs())
	}
}

func TestWaitingForTheLoginCanBeCancelled(t *testing.T) {
	h, err := openWith(t, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	h.withLogin(context.Background(), func() error {
		if err := h.withLogin(ctx, func() error { return nil }); err == nil {
			t.Error("two commands used the login at once")
		}
		return nil
	})
}

// The name was free in earlier versions, and must not make the registry unusable.
func TestBuiltInRuntimeWins(t *testing.T) {
	h, err := openWith(t, "")
	if err != nil {
		t.Fatal(err)
	}
	old := &adapters.Command{ID: "codex", Argv: []string{"old"}}
	if err := h.AddRuntime(old); err == nil {
		t.Error("a built-in name was registered")
	}
	h.Registry.Runtimes = map[string]*adapters.Command{"codex": old}
	if err := h.SaveRegistry(); err != nil {
		t.Fatal(err)
	}
	if h, err = OpenHome(h.Dir); err != nil {
		t.Fatal(err)
	}
	if a, err := h.Adapter("codex", Repository{}); err != nil || a.Provider() != adapters.OpenAI {
		t.Errorf("%v %v", a, err)
	}
}

func TestChatGPTLoginMustBePrivate(t *testing.T) {
	h, err := openWith(t, "")
	if err != nil {
		t.Fatal(err)
	}
	fakeCodex(t, h, authFile("chatgpt", syntheticJWT(48*time.Hour)), "")
	if err := os.Chmod(filepath.Join(h.chatgptDir(), "auth.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.ProviderCredential(context.Background(), adapters.OpenAI, time.Now()); err == nil {
		t.Error("a login that others can read was accepted")
	}
}

func TestChatGPTTokenGoesToOpenAIOnly(t *testing.T) {
	for _, extra := range []string{"  upstream: https://gateway.example\n", "  upstream: https://api.openai.com/v1\n", "  credential_env: OTHER\n", "  auth_scheme: bearer\n"} {
		if _, err := openWith(t, "  auth_scheme: x-api-key\nopenai:\n"+extra); err == nil {
			t.Errorf("accepted %q", extra)
		}
	}
}

func TestOtherRuntimesNeedConsentForThePlan(t *testing.T) {
	c := &adapters.Command{ID: "other", Argv: []string{"x"}, ModelProvider: adapters.OpenAI, TokenEnv: "T", BaseURLEnv: "U"}
	r := adapters.Request{Subscription: true, WorkerToken: "w", Policy: &api.Effective{}}
	if _, err := c.Launch(r); err == nil {
		t.Error("a runtime used the plan without consent")
	}
	c.AllowSubscription = true
	if l, err := c.Launch(r); err != nil || l.Env["U"] != "http://"+api.WorkerProxy+"/v1" {
		t.Errorf("%v %v", l, err)
	}
}

// Every runtime works with the project's toolchain, not only the built-in ones.
func TestRepositoryImageAppliesToEveryRuntime(t *testing.T) {
	h, err := openWith(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.AddRuntime(&adapters.Command{ID: "other", Argv: []string{"x"}, Base: "own", Dockerfile: "RUN one"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"claude", "codex", "other"} {
		a, err := h.Adapter(name, Repository{Base: "golang:1", Dockerfile: "RUN two"})
		if err != nil {
			t.Fatal(err)
		}
		if r := a.Runtime(); r.Base != "golang:1" || !strings.Contains(r.Dockerfile, "RUN two") {
			t.Errorf("%s: base %q", name, r.Base)
		}
	}
	if a, _ := h.Adapter("other", Repository{}); a.Runtime().Base != "own" || strings.Contains(a.Runtime().Dockerfile, "two") {
		t.Error("one project's image leaked into another's")
	}
}

func TestWorkloadOrder(t *testing.T) {
	agent := func(name, after string) string {
		return "  - {name: " + name + ", repository: /r, task: t, completion: [[\"true\"]], after: \"" + after + "\"}\n"
	}
	for body, ok := range map[string]bool{
		agent("a", "") + agent("b", "a") + agent("c", "b"): true,
		agent("a", "b") + agent("b", ""):                   false,
		agent("a", "a"):                                    false,
		agent("a", "nobody"):                               false,
	} {
		p := filepath.Join(t.TempDir(), "w.yaml")
		if err := os.WriteFile(p, []byte("version: 1\nname: w\nagents:\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadWorkload(p); (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
	}
}
