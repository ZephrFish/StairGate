package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stairgate/internal/adapters"
)

func TestClaudeLogin(t *testing.T) {
	t.Setenv("STAIRGATE_ANTHROPIC_API_KEY", "")
	dir := filepath.Join(t.TempDir(), "home")
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	h, err := OpenHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	token := "sk-ant-" + "oat01-" + strings.Repeat("synthetic", 5)
	for _, bad := range []string{"", "sk-ant-" + "api03-" + strings.Repeat("synthetic", 5), "sk-ant-" + "oat01-short", token + " x"} {
		if err := h.SaveClaudeToken(bad); err == nil || strings.Contains(err.Error(), "synthetic") {
			t.Errorf("a bad token gave %v", err)
		}
	}
	if err := h.SaveClaudeToken(token); err != nil {
		t.Fatal(err)
	}
	config := func() string {
		b, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if c := config(); strings.Contains(c, "synthetic") || !strings.Contains(c, "# dedicated Colima VM") || !strings.Contains(c, "retention_days: 90") {
		t.Errorf("config.yaml lost something or holds the token:\n%s", c)
	}
	if st, err := os.Stat(h.claudeTokenPath()); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("token file: %v %v", st, err)
	}
	again, err := OpenHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []*Home{h, again} {
		if s, _, err := x.ProviderCredential(context.Background(), adapters.Anthropic, time.Now()); err != nil || s != token || !x.Subscription(adapters.Anthropic) {
			t.Errorf("the saved token is not used: %v", err)
		}
	}
	if err := again.LogoutClaude(); err != nil {
		t.Fatal(err)
	}
	if again, err = OpenHome(dir); err != nil || again.Subscription(adapters.Anthropic) || again.Config.Provider.CredentialFile != "" {
		t.Errorf("still signed in: %v\n%s", err, config())
	}
	if _, err := os.Stat(h.claudeTokenPath()); !os.IsNotExist(err) {
		t.Error("the token was kept")
	}
	if err := again.LogoutClaude(); err != nil {
		t.Errorf("a second logout: %v", err)
	}
}

func TestClaudeLoginKeepsOtherGateways(t *testing.T) {
	h, err := openWith(t, "  auth_scheme: bearer\n  upstream: https://gateway.example\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SaveClaudeToken("sk-ant-" + "oat01-" + strings.Repeat("synthetic", 5)); err == nil {
		t.Error("a plan token would go to another gateway")
	}
}
