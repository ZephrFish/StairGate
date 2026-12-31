//go:build integration

package benchmarks

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"stairgate/internal/controller"
)

// TestBenchmarks measures on the dedicated engine. STAIRGATE_TEST_REPORT names
// a directory for benchmarks.json and benchmarks.md.
func TestBenchmarks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home")
	if _, err := controller.Init(dir); err != nil {
		t.Fatal(err)
	}
	h, err := controller.OpenHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Minute)
	defer cancel()
	r, err := Run(ctx, h, Options{Samples: 7, Log: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	out := os.Getenv("STAIRGATE_TEST_REPORT")
	if out == "" {
		out = t.TempDir()
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	j, err := os.Create(filepath.Join(out, "benchmarks.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	m, err := os.Create(filepath.Join(out, "benchmarks.md"))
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
}
