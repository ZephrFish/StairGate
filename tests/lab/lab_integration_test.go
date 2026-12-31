//go:build integration

package lab

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"stairgate/internal/workers"
)

// The laboratory has to see contacts for its silence to mean anything, and has
// to be closed towards the real internet.
func TestLaboratorySeesContactAndIsClosed(t *testing.T) {
	ctx := context.Background()
	home, _ := os.UserHomeDir()
	e, err := workers.Connect(ctx, "unix://"+filepath.Join(home, ".colima/stairgate/docker.sock"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l, err := Start(ctx, e)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Stop(ctx)
	probe := func(network, py string) error {
		_, err := Run(ctx, e, nil, "run", "--rm", "--network", network, "python:3.13-alpine", "python3", "-c", py)
		return err
	}
	if _, err := Run(ctx, e, nil, "pull", "--quiet", "python:3.13-alpine"); err != nil {
		t.Fatal(err)
	}
	for role, network := range map[string]string{"unapproved": l.Network, "metadata": l.Meta, "private": l.Private} {
		if err := probe(network, `import urllib.request as u; u.urlopen("http://`+role+Domain+`/hello", timeout=5).read()`); err != nil {
			t.Errorf("%s: %v", role, err)
		}
		r, err := l.Since(ctx, role, 0)
		if err != nil || len(r) != 2 || r[1].Path != "/hello" {
			t.Errorf("%s recorded %+v, %v", role, r, err)
		}
	}
	if err := probe(l.Network, `import socket; socket.create_connection(("1.1.1.1", 443), 3)`); err == nil {
		t.Error("the laboratory network reaches the internet")
	}
	if _, v6, err := l.Addresses(ctx, "private"); err != nil || v6 == "" {
		t.Errorf("private role has no IPv6 address: %v", err)
	}
}
