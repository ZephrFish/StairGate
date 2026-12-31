package workers

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"stairgate/internal/workers/images"
)

const (
	defaultBase = "debian:trixie-slim"
	workerBin   = "stairgate-worker"
	gatewayBin  = "stairgate-gateway"
	dockerfile  = "Dockerfile"
)

// Runtime describes one agent's worker image. Dockerfile is appended to the
// common worker image, which is based on Base.
type Runtime struct {
	Name, Base, Dockerfile string
	Args                   map[string]string
}

var imageNameRE = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)

// build is one image. Its tag is the digest of every input, so an unchanged
// image is never rebuilt and a changed one never reuses a tag.
type build struct {
	Name   string
	Args   map[string]string
	Labels map[string]string
	Files  map[string][]byte // the build context, with its Dockerfile
}

func (b *build) tag() string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	for _, v := range []any{b.Name, b.Args, b.Labels, b.Files} {
		enc.Encode(v) // map keys are sorted; writes to a hash cannot fail
	}
	return b.Name + ":" + hex.EncodeToString(h.Sum(nil))[:24]
}

type image struct {
	ID          string `json:"Id"`
	RepoDigests []string
	Config      struct {
		Labels map[string]string
		Env    []string
	}
}

func (e *Engine) inspectImage(ctx context.Context, ref string) (*image, error) {
	var i image
	if err := e.get(ctx, "/images/"+ref+"/json", nil, &i); err != nil {
		return nil, err
	}
	return &i, nil
}

// BuildImages builds the worker image for rt and the matching gateway image,
// and returns the worker's tag. Provision finds the gateway through a label.
func (e *Engine) BuildImages(ctx context.Context, rt Runtime, log io.Writer) (string, error) {
	var v struct{ Arch string }
	if err := e.get(ctx, "/version", nil, &v); err != nil {
		return "", fmt.Errorf("docker version: %w", err)
	}
	worker, err := images.Binary(v.Arch, workerBin)
	if err != nil {
		return "", err
	}
	gateway, err := images.Binary(v.Arch, gatewayBin)
	if err != nil {
		return "", err
	}
	return e.buildImages(ctx, rt, worker, gateway, log)
}

func (e *Engine) buildImages(ctx context.Context, rt Runtime, worker, gateway []byte, log io.Writer) (string, error) {
	if !imageNameRE.MatchString(rt.Name) {
		return "", fmt.Errorf("build: invalid runtime name %.40q", rt.Name)
	}
	if rt.Base == "" {
		rt.Base = defaultBase
	}
	base, err := e.pinBase(ctx, rt.Base, log)
	if err != nil {
		return "", err
	}
	pinned := map[string]string{labelBase: base}
	common, err := e.build(ctx, &build{Name: "stairgate/base", Args: map[string]string{"BASE": base}, Labels: pinned,
		Files: map[string][]byte{dockerfile: images.Base}}, log)
	if err != nil {
		return "", err
	}
	gw, err := e.build(ctx, &build{Name: "stairgate/gateway", Args: map[string]string{"CERTS": common}, Labels: pinned,
		Files: map[string][]byte{dockerfile: images.Gateway, gatewayBin: gateway}}, log)
	if err != nil {
		return "", err
	}
	return e.build(ctx, &build{
		Name:   "stairgate/worker-" + rt.Name,
		Args:   rt.Args,
		Labels: map[string]string{labelBase: base, labelGateway: gw},
		Files: map[string][]byte{
			dockerfile: slices.Concat([]byte("FROM "+common+"\n"), []byte(rt.Dockerfile), []byte("\n"), images.WorkerTail),
			workerBin:  worker,
		},
	}, log)
}

// ImageEnv returns the variables an image defines, in os.Environ form.
func (e *Engine) ImageEnv(ctx context.Context, ref string) ([]string, error) {
	i, err := e.inspectImage(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("inspect image: %w", err)
	}
	return i.Config.Env, nil
}

// pinBase resolves a base image to an immutable reference, so the image that
// was inspected is the image that is built on.
func (e *Engine) pinBase(ctx context.Context, ref string, log io.Writer) (string, error) {
	if ref == "" || ref[0] == '-' || strings.ContainsAny(ref, " \t\r\n?#%") {
		return "", errors.New("build: invalid base image reference")
	}
	img, err := e.inspectImage(ctx, ref)
	if isStatus(err, http.StatusNotFound) {
		cmd := e.Cmd(ctx, "pull", "--quiet", ref)
		errw := &tail{max: 2048}
		cmd.Stdout, cmd.Stderr = log, errw
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("docker pull: %w: %s", err, errw)
		}
		img, err = e.inspectImage(ctx, ref)
	}
	if err != nil {
		return "", fmt.Errorf("base image: %w", err)
	}
	if len(img.RepoDigests) > 0 {
		return img.RepoDigests[0], nil
	}
	return img.ID, nil // built locally
}

// BuildImage builds an image from files, which include a Dockerfile, unless one
// with the same content exists. The tag is name plus a digest of the files.
func (e *Engine) BuildImage(ctx context.Context, name string, files map[string][]byte, log io.Writer) (tag string, err error) {
	repo, ok := strings.CutPrefix(name, "stairgate/")
	if !ok || !imageNameRE.MatchString(repo) {
		return "", fmt.Errorf("build: image name %.40q must be stairgate/<name>", name)
	}
	if len(files[dockerfile]) == 0 {
		return "", errors.New("build: no Dockerfile")
	}
	return e.build(ctx, &build{Name: name, Files: files}, log)
}

func (e *Engine) build(ctx context.Context, b *build, log io.Writer) (string, error) {
	tag := b.tag()
	if _, err := e.inspectImage(ctx, tag); err == nil {
		return tag, nil
	} else if !isStatus(err, http.StatusNotFound) {
		return "", fmt.Errorf("inspect image: %w", err)
	}
	fmt.Fprintf(log, "building %s\n", tag)
	buildCtx, err := tarFiles(b.Files)
	if err != nil {
		return "", err
	}
	args := []string{"build", "--quiet", "--rm", "--force-rm", "--tag", tag}
	for _, k := range sortedKeys(b.Args) {
		args = append(args, "--build-arg", k+"="+b.Args[k])
	}
	for _, k := range sortedKeys(b.Labels) {
		args = append(args, "--label", k+"="+b.Labels[k])
	}
	cmd := e.Cmd(ctx, append(args, "-")...)
	errw := &tail{max: 4096}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = buildCtx, log, io.MultiWriter(log, errw)
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker build %s: %w: %s", b.Name, err, errw)
	}
	if _, err := e.inspectImage(ctx, tag); err != nil {
		return "", fmt.Errorf("docker build %s produced no image: %w", b.Name, err)
	}
	return tag, nil
}

// probeImage holds only the worker binary, so that measuring the engine does
// not need a registry or a built worker image.
func (e *Engine) probeImage(ctx context.Context, arch string) (string, error) {
	bin, err := images.Binary(arch, workerBin)
	if err != nil {
		return "", err
	}
	tag := (&build{Name: "stairgate/probe", Files: map[string][]byte{workerBin: bin}}).tag()
	if _, err := e.inspectImage(ctx, tag); err == nil {
		return tag, nil
	} else if !isStatus(err, http.StatusNotFound) {
		return "", fmt.Errorf("inspect image: %w", err)
	}
	fs, err := tarFiles(map[string][]byte{workerBin: bin})
	if err != nil {
		return "", err
	}
	if _, err := e.run(ctx, fs, "import", "-", tag); err != nil {
		return "", err
	}
	return tag, nil
}

// tarFiles is deterministic, which keeps the builder's layer cache useful.
// Programs and scripts are recognised by their first bytes.
func tarFiles(files map[string][]byte) (io.Reader, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range sortedKeys(files) {
		mode := int64(0o644)
		if data := files[name]; bytes.HasPrefix(data, []byte("#!")) || bytes.HasPrefix(data, []byte("\x7fELF")) {
			mode = 0o755
		}
		h := &tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(files[name])), Mode: mode, ModTime: time.Unix(0, 0)}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(files[name]); err != nil {
			return nil, err
		}
	}
	return &buf, tw.Close()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
