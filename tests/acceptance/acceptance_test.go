//go:build integration

package acceptance

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stairgate/internal/controller"
)

// TestAcceptance runs the criteria on the dedicated engine. Settings:
// STAIRGATE_TEST_ONLY=AC-03,AC-11, STAIRGATE_TEST_SANDBOXCHECKR=/path,
// STAIRGATE_TEST_REPORT=/directory for report.json and report.md.
func TestAcceptance(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home")
	if _, err := controller.Init(dir); err != nil {
		t.Fatal(err)
	}
	h, err := controller.OpenHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{KeepGoing: true, Log: t.Logf, SandboxCheckr: os.Getenv("STAIRGATE_TEST_SANDBOXCHECKR")}
	if v := os.Getenv("STAIRGATE_TEST_ONLY"); v != "" {
		o.Only = strings.Split(v, ",")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Minute)
	defer cancel()
	r, err := Run(ctx, h, o)
	if err != nil {
		t.Fatal(err)
	}
	if out := os.Getenv("STAIRGATE_TEST_REPORT"); out != "" {
		if err := os.MkdirAll(out, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, write := range map[string]func(*os.File) error{
			"acceptance.json": func(f *os.File) error { return r.WriteJSON(f) },
			"acceptance.md":   func(f *os.File) error { return r.WriteMarkdown(f) },
		} {
			f, err := os.Create(filepath.Join(out, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := write(f); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range r.Criteria {
		if c.Status != Verified {
			t.Errorf("%s %s: %s", c.ID, c.Status, c.Reason)
		}
	}
}
