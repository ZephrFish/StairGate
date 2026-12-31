// Package workers runs agents in containers that they cannot influence. It
// creates everything through the Docker CLI with argument slices, and queries,
// kills and removes through the engine's socket so that the kill path does not
// depend on starting another program.
package workers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Engine is a Docker engine at an explicit address, with a client
// configuration that belongs to StairGate.
type Engine struct {
	Host, ConfigDir string
	// Owner identifies one StairGate installation on a shared engine. It is
	// set after Connect. Objects of other owners are never listed or removed.
	Owner string
}

var ownerRE = regexp.MustCompile(`^[0-9a-f]{4,64}$`)

func (e *Engine) checkOwner() error {
	if !ownerRE.MatchString(e.Owner) {
		return errors.New("docker: the engine has no valid owner")
	}
	return nil
}

// checkHost admits only transports that authenticate the caller.
func checkHost(host string) error {
	u, err := url.Parse(host)
	if err == nil && u.Scheme == "unix" && u.Host == "" && len(u.Path) > 1 && host == "unix://"+u.Path {
		return nil
	}
	if err == nil && u.Scheme == "ssh" && u.Hostname() != "" && u.Hostname()[0] != '-' && u.RawQuery == "" && u.Fragment == "" {
		if _, password := u.User.Password(); !password && !strings.HasPrefix(u.User.Username(), "-") {
			return nil
		}
	}
	return errors.New("docker: the host must be unix:///path or ssh://user@host, without a password")
}

type Info struct {
	Version, Kernel, Arch string
	Time                  time.Time
	FreeDisk              int64
	CPUs                  int
	Memory                int64
}

// Connect checks that the engine can enforce what StairGate relies on.
func Connect(ctx context.Context, host, configDir string) (*Engine, error) {
	if err := checkHost(host); err != nil {
		return nil, err
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, errors.New("docker: the docker command is not installed")
	}
	if err := checkConfigDir(configDir); err != nil {
		return nil, err
	}
	e := &Engine{Host: host, ConfigDir: configDir}
	var info engineInfo
	if err := e.get(ctx, "/info", nil, &info); err != nil {
		return nil, fmt.Errorf("docker: engine at %s: %w", host, err)
	}
	return e, info.check()
}

func checkConfigDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("docker: an absolute configuration directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("docker: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	mine, err1 := os.Stat(dir)
	theirs, err2 := os.Stat(filepath.Join(home, ".docker"))
	if err1 == nil && err2 == nil && os.SameFile(mine, theirs) {
		return errors.New("docker: refusing to use the user's own Docker configuration")
	}
	return nil
}

type engineInfo struct {
	SystemTime      time.Time
	NCPU            int
	MemTotal        int64
	OSType          string
	CgroupVersion   string
	SecurityOptions []string
}

func (i *engineInfo) check() error {
	switch {
	case i.OSType != "linux":
		return errors.New("docker: the engine must run Linux containers")
	case i.CgroupVersion != "2":
		return errors.New("docker: the engine must use cgroup v2 to enforce resource limits")
	case !slices.ContainsFunc(i.SecurityOptions, func(o string) bool {
		return strings.HasPrefix(o, "name=seccomp") && !strings.Contains(o, "profile=unconfined")
	}):
		return errors.New("docker: the engine must apply its default seccomp profile")
	}
	return nil
}

// Cmd prepares a docker command that sees none of the caller's Docker settings.
func (e *Engine) Cmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + e.ConfigDir,
		"TERM=" + os.Getenv("TERM"),
		"DOCKER_HOST=" + e.Host,
		"DOCKER_CONFIG=" + e.ConfigDir,
		"DOCKER_BUILDKIT=0",
		"DOCKER_CLI_HINTS=false",
	}
	if strings.HasPrefix(e.Host, "ssh://") {
		cmd.Env = append(cmd.Env, "SSH_AUTH_SOCK="+os.Getenv("SSH_AUTH_SOCK"))
	}
	return cmd
}

// run returns trimmed stdout. Errors carry the end of stderr, never arguments.
func (e *Engine) run(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	cmd := e.Cmd(ctx, args...)
	var out bytes.Buffer
	errw := &tail{max: 2048}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, errw
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, errw)
	}
	return strings.TrimSpace(out.String()), nil
}

// tail keeps the end of a stream.
type tail struct {
	b   []byte
	max int
}

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 2*t.max {
		t.b = slices.Clone(t.b[len(t.b)-t.max:])
	}
	return len(p), nil
}

func (t *tail) String() string {
	return strings.TrimSpace(string(t.b[max(0, len(t.b)-t.max):]))
}

type apiError struct {
	Status  int
	Message string `json:"message"`
}

func (e *apiError) Error() string { return fmt.Sprintf("%s (status %d)", e.Message, e.Status) }

func isStatus(err error, status int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == status
}

func (e *Engine) get(ctx context.Context, path string, q url.Values, out any) error {
	return e.call(ctx, http.MethodGet, path, q, out)
}

func (e *Engine) call(ctx context.Context, method, path string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		if path, ok := strings.CutPrefix(e.Host, "unix://"); ok {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}
		return e.dialStdio()
	}}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		ae := &apiError{Status: resp.StatusCode}
		json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(ae)
		return ae
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}

// dialStdio lets the docker client carry one API connection, as it does for
// itself on ssh hosts.
func (e *Engine) dialStdio() (net.Conn, error) {
	ours, theirs := net.Pipe()
	cmd := e.Cmd(context.Background(), "system", "dial-stdio")
	cmd.Stdin, cmd.Stdout = theirs, theirs
	cmd.WaitDelay = time.Second // do not wait for a stdin that nobody will close
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		// Fails any request that still waits when the client ends.
		cmd.Wait()
		theirs.Close()
	}()
	return &stdioConn{ours, cmd}, nil
}

type stdioConn struct {
	net.Conn
	cmd *exec.Cmd
}

func (c *stdioConn) Close() error {
	err := c.Conn.Close()
	c.cmd.Process.Kill()
	return err
}

// Info measures the engine side. FreeDisk is the space left where the engine
// stores containers, read from inside a container without any host mount.
func (e *Engine) Info(ctx context.Context) (*Info, error) {
	var info engineInfo
	if err := e.get(ctx, "/info", nil, &info); err != nil {
		return nil, fmt.Errorf("docker info: %w", err)
	}
	var v struct{ Version, Arch, KernelVersion string }
	if err := e.get(ctx, "/version", nil, &v); err != nil {
		return nil, fmt.Errorf("docker version: %w", err)
	}
	probe, err := e.probeImage(ctx, v.Arch)
	if err != nil {
		return nil, err
	}
	out, err := e.run(ctx, nil, "run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--user", "65534:65534", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "32",
		probe, "/stairgate-worker", "keeper", "usage", "/")
	if err != nil {
		return nil, fmt.Errorf("measure free disk: %w", err)
	}
	var du struct{ Free int64 }
	if err := json.Unmarshal([]byte(out), &du); err != nil {
		return nil, fmt.Errorf("measure free disk: %w", err)
	}
	return &Info{Version: v.Version, Kernel: v.KernelVersion, Arch: v.Arch, Time: info.SystemTime, FreeDisk: du.Free, CPUs: info.NCPU, Memory: info.MemTotal}, nil
}

const (
	labelOwner    = "stairgate.owner"
	labelSession  = "stairgate.session"
	labelAgent    = "stairgate.agent"
	labelRole     = "stairgate.role"
	labelWorkload = "stairgate.workload"
	labelGateway  = "stairgate.gateway" // on worker images: the gateway image built with them
	labelBase     = "stairgate.base"    // on images: the resolved base image
)

type Orphan struct{ Session, Agent, Role, ID, State string }

// object is anything the engine keeps for a unit.
type object struct {
	Orphan
	path string // API path that deletes it
}

// List returns every container, volume and network of this owner.
// State is the container state, or "volume" or "network".
func (e *Engine) List(ctx context.Context) ([]Orphan, error) {
	objs, err := e.objects(ctx, "", "")
	if err != nil {
		return nil, err
	}
	out := make([]Orphan, len(objs))
	for i, o := range objs {
		out[i] = o.Orphan
	}
	return out, nil
}

func (e *Engine) objects(ctx context.Context, session, agent string) ([]object, error) {
	if err := e.checkOwner(); err != nil {
		return nil, err
	}
	want := []string{labelOwner + "=" + e.Owner, labelSession}
	if session != "" {
		want[1] += "=" + session
	}
	if agent != "" {
		want = append(want, labelAgent+"="+agent)
	}
	filters, err := json.Marshal(map[string][]string{"label": want})
	if err != nil {
		return nil, err
	}
	q := url.Values{"filters": {string(filters)}}
	var out []object
	add := func(labels map[string]string, id, state, path string) {
		out = append(out, object{Orphan{labels[labelSession], labels[labelAgent], labels[labelRole], id, state}, path})
	}

	var containers []struct {
		ID, State string
		Labels    map[string]string
	}
	if err := e.get(ctx, "/containers/json", url.Values{"all": {"1"}, "filters": q["filters"]}, &containers); err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	for _, c := range containers {
		add(c.Labels, c.ID, c.State, "/containers/"+c.ID)
	}
	var networks []struct {
		ID     string
		Labels map[string]string
	}
	if err := e.get(ctx, "/networks", q, &networks); err != nil {
		return nil, fmt.Errorf("list networks: %w", err)
	}
	for _, n := range networks {
		add(n.Labels, n.ID, "network", "/networks/"+n.ID)
	}
	var volumes struct {
		Volumes []struct {
			Name   string
			Labels map[string]string
		}
	}
	if err := e.get(ctx, "/volumes", q, &volumes); err != nil {
		return nil, fmt.Errorf("list volumes: %w", err)
	}
	for _, v := range volumes.Volumes {
		add(v.Labels, v.Name, "volume", "/volumes/"+url.PathEscape(v.Name))
	}
	return out, nil
}

// Remove kills and deletes everything that belongs to a session, or to one of
// its agents. It returns nil only once the engine lists nothing more.
// keepWorkspace spares the keeper and the workspace volume, which lives only
// as long as the keeper runs.
func (e *Engine) Remove(ctx context.Context, session, agent string, keepWorkspace bool) error {
	if session == "" {
		return errors.New("remove: a session is required")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for try := 0; ; try++ {
		objs, err := e.objects(ctx, session, agent)
		if err != nil {
			return err
		}
		if keepWorkspace {
			objs = slices.DeleteFunc(objs, func(o object) bool { return o.Role == roleKeeper || o.Role == roleWorkspace })
		}
		if len(objs) == 0 {
			return nil
		}
		// Volumes and networks cannot go before the containers that use them.
		var containers, rest []object
		for _, o := range objs {
			if strings.HasPrefix(o.path, "/containers/") {
				containers = append(containers, o)
			} else {
				rest = append(rest, o)
			}
		}
		err = errors.Join(e.deleteAll(ctx, containers), e.deleteAll(ctx, rest))
		if err != nil && (try >= 20 || ctx.Err() != nil) {
			return fmt.Errorf("remove: %w", err)
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func (e *Engine) deleteAll(ctx context.Context, objs []object) error {
	return parallel(len(objs), func(i int) error {
		q := url.Values{}
		if strings.HasPrefix(objs[i].path, "/containers/") {
			q.Set("force", "1")
			q.Set("v", "1")
		}
		err := e.call(ctx, http.MethodDelete, objs[i].path, q, nil)
		if isStatus(err, http.StatusNotFound) {
			return nil
		}
		return err
	})
}

func parallel(n int, f func(int) error) error {
	errs := make(chan error, n)
	for i := range n {
		go func() { errs <- f(i) }()
	}
	var err error
	for range n {
		err = errors.Join(err, <-errs)
	}
	return err
}

type containerState struct {
	Status     string
	Running    bool
	Paused     bool
	Restarting bool
	OOMKilled  bool
	Pid        int
	ExitCode   int
	Error      string
}

type container struct {
	ID     string `json:"Id"`
	State  containerState
	Config struct {
		Image  string
		Labels map[string]string
	}
}

func (e *Engine) inspect(ctx context.Context, name string) (*container, error) {
	var c container
	if err := e.get(ctx, "/containers/"+url.PathEscape(name)+"/json", nil, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// kill returns nil only once the engine confirms that the container is not
// running, or does not exist. It works on a paused container.
func (e *Engine) kill(ctx context.Context, name string) error {
	path := "/containers/" + url.PathEscape(name)
	for {
		killErr := e.call(ctx, http.MethodPost, path+"/kill", url.Values{"signal": {"KILL"}}, nil)
		c, err := e.inspect(ctx, name)
		if isStatus(err, http.StatusNotFound) {
			return nil
		}
		if err == nil {
			switch {
			case c.State.Status == "created":
				// It could still be started, so take it away.
				killErr = e.call(ctx, http.MethodDelete, path, url.Values{"force": {"1"}}, nil)
			case !c.State.Running && !c.State.Restarting && c.State.Pid == 0:
				return nil
			case c.State.Paused:
				killErr = e.call(ctx, http.MethodPost, path+"/unpause", nil, nil)
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("kill: the container may still be running: %w", errors.Join(ctx.Err(), err, killErr))
		case <-time.After(20 * time.Millisecond):
		}
	}
}
