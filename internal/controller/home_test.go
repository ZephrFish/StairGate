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

func openWith(t *testing.T, provider string) (*Home, error) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "home")
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("provider:\n"+provider), 0o600); err != nil {
		t.Fatal(err)
	}
	return OpenHome(dir)
}

func TestSubscriptionTokenGoesToAnthropicOnly(t *testing.T) {
	for _, upstream := range []string{"https://gateway.example", "https://api.anthropic.com.example", "https://api.anthropic.com/other"} {
		if _, err := openWith(t, "  auth_scheme: subscription\n  upstream: "+upstream+"\n"); err == nil {
			t.Errorf("a plan token would be sent to %s", upstream)
		}
	}
}

func TestCredentialKindMustMatchScheme(t *testing.T) {
	apiKey, plan := "sk-ant-"+"api03-synthetic", "sk-ant-"+"oat01-synthetic"
	for _, c := range []struct {
		scheme, env, value string
		ok                 bool
	}{
		{"subscription", "STAIRGATE_CLAUDE_OAUTH_TOKEN", plan + "\n", true},
		{"subscription", "STAIRGATE_CLAUDE_OAUTH_TOKEN", apiKey, false},
		{"subscription", "STAIRGATE_ANTHROPIC_API_KEY", apiKey, false}, // never falls back to a billed key
		{"x-api-key", "STAIRGATE_ANTHROPIC_API_KEY", apiKey, true},
		{"x-api-key", "STAIRGATE_ANTHROPIC_API_KEY", plan, false},
		{"bearer", "STAIRGATE_ANTHROPIC_API_KEY", plan, false},
	} {
		t.Setenv("STAIRGATE_CLAUDE_OAUTH_TOKEN", "")
		t.Setenv("STAIRGATE_ANTHROPIC_API_KEY", "")
		t.Setenv(c.env, c.value)
		h, err := openWith(t, "  auth_scheme: "+c.scheme+"\n")
		if err != nil {
			t.Fatal(err)
		}
		s, _, err := h.ProviderCredential(context.Background(), adapters.Anthropic, time.Time{})
		if (err == nil) != c.ok || c.ok && s != strings.TrimSpace(c.value) {
			t.Errorf("%s with %s: accepted=%v", c.scheme, c.env, err == nil)
		}
		if err != nil && strings.Contains(err.Error(), "synthetic") {
			t.Errorf("%s: the error shows the credential", c.scheme)
		}
	}
}
