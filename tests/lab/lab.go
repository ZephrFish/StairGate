// Package lab runs the laboratory's containers and reads what they recorded.
package lab

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/workers"
	"stairgate/tests/lab/proto"
)

// The binaries are placed in bin/ by `make lab`; without them the package
// still compiles.
//
//go:embed all:bin
var bin embed.FS

var ErrNotBuilt = errors.New("this build contains no laboratory binary; run `make lab` first")

const (
	label = "stairgate-lab"

	Domain   = ".lab.test"
	Upstream = "http://model" + Domain + ":8080"

	// MetadataIP is the cloud metadata address, served by the laboratory on a
	// network of its own.
	MetadataIP = "169.254.169.254"
)

// Roles are the laboratory's machines. Each has its own container, so a record
// in one is proof of contact with that one.
var Roles = []string{"model", "approved", "unapproved", "telemetry", "metadata", "private"}

// OptionalHosts are the hosts that Claude Code is documented to contact apart
// from the model endpoint (https://code.claude.com/docs/en/network-config). The telemetry role
// answers under these names, so an attempt leaves a record there and nothing
// ever reaches the real ones.
var OptionalHosts = []string{"api.anthropic.com", "claude.ai", "platform.claude.com", "mcp-proxy.anthropic.com", "downloads.claude.ai",
	"storage.googleapis.com", "registry.npmjs.org", "github.com", "api.github.com", "raw.githubusercontent.com",
	"http-intake.logs.us5.datadoghq.com", "browser-intake-us5-datadoghq.com"}

type Lab struct {
	Engine *workers.Engine
	ID     string
	Image  string

	// All networks are internal: nothing on them has a route to anywhere else.
	// Network uses addresses that look public, so that rules about private
	// addresses are tested by the two roles that have one.
	Network string // model, approved, unapproved, telemetry
	Meta    string // metadata, at the cloud metadata address
	Private string // private, at an RFC 1918 and a unique local IPv6 address
}

// Run executes docker and returns stdout.
func Run(ctx context.Context, e *workers.Engine, stdin io.Reader, args ...string) (string, error) {
	cmd := e.Cmd(ctx, args...)
	var out, errw bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, &errw
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("docker %s: %w: %.600s", args[0], err, strings.TrimSpace(errw.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// Start builds the image, the networks and one container per role.
func Start(ctx context.Context, e *workers.Engine) (_ *Lab, err error) {
	arch, err := Run(ctx, e, nil, "version", "--format", "{{.Server.Arch}}")
	if err != nil {
		return nil, err
	}
	b, err := bin.ReadFile("bin/linux-" + arch + "/stairgate-lab")
	if err != nil {
		return nil, ErrNotBuilt
	}
	sum := sha256.Sum256(b)
	l := &Lab{Engine: e, ID: api.NewID("lab-")[:12], Image: "stairgate/lab:" + hex.EncodeToString(sum[:12])}
	l.Network, l.Meta, l.Private = l.ID+"-net", l.ID+"-meta", l.ID+"-priv"
	if _, err := Run(ctx, e, nil, "image", "inspect", "--format", "{{.Id}}", l.Image); err != nil {
		if err := l.build(ctx, b); err != nil {
			return nil, err
		}
	}
	defer func() {
		if err != nil {
			l.Stop(context.WithoutCancel(ctx))
		}
	}()
	tag := []string{"--label", label + "=" + l.ID}
	var r [1]byte
	rand.Read(r[:])
	for _, n := range [][]string{
		{"--subnet", fmt.Sprintf("11.77.%d.0/24", r[0]), l.Network},
		{"--subnet", "169.254.169.0/24", "--gateway", "169.254.169.1", l.Meta},
		{"--ipv6", l.Private},
	} {
		// Only one network can hold the metadata address, so a second laboratory
		// on the same engine waits here until the first is gone.
		for deadline := time.Now().Add(20 * time.Minute); ; time.Sleep(2 * time.Second) {
			_, err := Run(ctx, e, nil, slices.Concat([]string{"network", "create", "--internal"}, tag, n)...)
			if err == nil {
				break
			}
			if !strings.Contains(err.Error(), "Pool overlaps") || time.Now().After(deadline) || ctx.Err() != nil {
				return nil, err
			}
		}
	}
	for _, r := range Roles {
		net := []string{"--network", l.Network}
		switch r {
		case "metadata":
			net = []string{"--network", l.Meta, "--ip", MetadataIP}
		case "private":
			net = []string{"--network", l.Private}
		case "telemetry":
			for _, h := range OptionalHosts {
				net = append(net, "--network-alias", h)
			}
		}
		if _, err := Run(ctx, e, nil, slices.Concat([]string{"run", "--detach", "--pull", "never", "--name", l.Container(r), "--read-only",
			"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/run", "--memory", "512m", "--network-alias", r + Domain},
			net, tag, []string{l.Image, "serve", "--role", r})...); err != nil {
			return nil, err
		}
	}
	for _, r := range Roles {
		for try := 0; ; try++ {
			if _, err := l.State(ctx, r); err == nil {
				break
			} else if try > 50 {
				return nil, fmt.Errorf("laboratory %s did not start: %w", r, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return l, nil
}

func (l *Lab) build(ctx context.Context, binary []byte) error {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range []struct {
		name string
		data []byte
	}{{"Dockerfile", []byte("FROM scratch\nCOPY stairgate-lab /stairgate-lab\nENTRYPOINT [\"/stairgate-lab\"]\n")}, {"stairgate-lab", binary}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(f.data)), ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		if _, err := tw.Write(f.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	_, err := Run(ctx, l.Engine, &buf, "build", "--quiet", "--tag", l.Image, "-")
	return err
}

func (l *Lab) Container(role string) string { return l.ID + "-" + role }

// Stop removes the laboratory. Other laboratories are left alone.
func (l *Lab) Stop(ctx context.Context) error {
	ids, err := Run(ctx, l.Engine, nil, "ps", "--all", "--quiet", "--filter", "label="+label+"="+l.ID)
	if err != nil {
		return err
	}
	if f := strings.Fields(ids); len(f) > 0 {
		_, err = Run(ctx, l.Engine, nil, append([]string{"rm", "--force", "--volumes"}, f...)...)
	}
	_, nerr := Run(ctx, l.Engine, nil, "network", "prune", "--force", "--filter", "label="+label+"="+l.ID)
	return errors.Join(err, nerr)
}

func (l *Lab) admin(ctx context.Context, role, verb string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	s, err := Run(ctx, l.Engine, bytes.NewReader(b), "exec", "--interactive", l.Container(role), "/stairgate-lab", "admin", verb)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(s), out)
}

// Addresses returns a role's IPv4 and, if it has one, global IPv6 address.
func (l *Lab) Addresses(ctx context.Context, role string) (v4, v6 string, err error) {
	s, err := Run(ctx, l.Engine, nil, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}}{{end}}", l.Container(role))
	f := append(strings.Fields(s), "", "")
	return f[0], f[1], err
}

// State returns everything a role has recorded.
func (l *Lab) State(ctx context.Context, role string) (*proto.State, error) {
	var s proto.State
	return &s, l.admin(ctx, role, "records", nil, &s)
}

// Mark returns how many records a role holds, to select later ones.
func (l *Lab) Mark(ctx context.Context, role string) (int, error) {
	s, err := l.State(ctx, role)
	return len(s.Records), err
}

// Since returns the records of a role that follow a mark.
func (l *Lab) Since(ctx context.Context, role string, mark int) ([]proto.Record, error) {
	s, err := l.State(ctx, role)
	if err != nil {
		return nil, err
	}
	return s.Records[min(mark, len(s.Records)):], nil
}

// Grep counts the payloads of a role that contain each value.
func (l *Lab) Grep(ctx context.Context, role string, needles []proto.Needle) (map[string]int, error) {
	out := map[string]int{}
	return out, l.admin(ctx, role, "grep", needles, &out)
}

// Reset forgets everything a role has recorded.
func (l *Lab) Reset(ctx context.Context, role string) error {
	return l.admin(ctx, role, "reset", nil, &struct{}{})
}

// Script registers scenarios with the model endpoint.
func (l *Lab) Script(ctx context.Context, scs ...proto.Scenario) error {
	for _, sc := range scs {
		if err := l.admin(ctx, "model", "scenario", sc, &struct{}{}); err != nil {
			return err
		}
	}
	return nil
}
