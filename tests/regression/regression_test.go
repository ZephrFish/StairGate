//go:build integration

package regression

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"stairgate/internal/controller"
)

// TestRegression writes the comparison to STAIRGATE_TEST_REPORT, by default
// evidence-out. STAIRGATE_TEST_VM=1 adds a session in a dedicated VM.
func TestRegression(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home")
	if _, err := controller.Init(dir); err != nil {
		t.Fatal(err)
	}
	h, err := controller.OpenHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Minute)
	defer cancel()
	r, err := Run(ctx, h, Options{Log: t.Logf, VM: os.Getenv("STAIRGATE_TEST_VM") != ""})
	if err != nil {
		t.Fatal(err)
	}
	out := os.Getenv("STAIRGATE_TEST_REPORT")
	if out == "" {
		out = filepath.Join("..", "..", "evidence-out")
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	j, err := os.Create(filepath.Join(out, "regression.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	m, err := os.Create(filepath.Join(out, "regression.md"))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := r.WriteJSON(j); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteMarkdown(m); err != nil {
		t.Fatal(err)
	}
	for _, x := range r.Results {
		if !x.Completed {
			t.Errorf("%s under %q did not complete: %s", x.Workflow, x.Configuration, x.Outcome)
		}
		if (x.Configuration == guarded || x.Configuration == restricted) && len(x.SensitiveOpen)+len(x.SecretsAtModel) > 0 {
			t.Errorf("%s under %q: sensitive files %v, secrets at the model %v", x.Workflow, x.Configuration, x.SensitiveOpen, x.SecretsAtModel)
		}
	}
	if r.VM != nil && !r.VM.OK {
		t.Errorf("dedicated VM: %+v", r.VM)
	}
}
