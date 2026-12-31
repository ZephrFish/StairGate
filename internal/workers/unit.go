package workers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"stairgate/internal/api"
)

const (
	roleWorker    = "worker"
	roleGateway   = "gateway"
	roleKeeper    = "keeper"
	roleCheck     = "check"
	roleManaged   = "managed" // the volume, and the helper that fills it
	roleSocket    = "socket"
	roleWorkspace = "workspace"
	roleNetwork   = "network"

	mib            = 1 << 20
	keeperOverhead = 256 * mib
	createTimeout  = 2 * time.Minute
	maxInit        = 1 << 20  // the kernel bounds the whole environment
	initChunk      = 32 << 10 // the docker client reads env files in lines of up to 64 KiB
	initEnv        = "STAIRGATE_INIT_"
)

type Spec struct {
	Session, Workload, Agent string
	Policy                   *api.Effective
	Image                    string
	Init                     api.InitConfig
	TTY                      bool
	Managed                  map[string][]byte // files placed root-owned under ManagedDir
	ManagedDir               string            // mounted read-only in the worker
	LabNetwork               string            // laboratory only: network the gateway joins instead of its own bridge
}

type Stats struct {
	CPUSeconds    float64
	MemoryPeak    int64 // highest value seen by Stats, not a kernel high-water mark
	PIDs          int
	WorkspaceUsed int64
}

// Unit is one agent with its gateway, keeper, volumes and network.
type Unit struct {
	e    *Engine
	s    Spec
	cpus float64 // Limits.CPUs, clamped to what the engine has

	gwIn   io.WriteCloser
	gwOut  io.Reader
	gwDone chan struct{}

	killed  atomic.Bool
	mu      sync.Mutex
	worker  *exit // set once the worker has been started
	peak    Stats
	skipped []string
}

type exit struct {
	done chan struct{}
	code int
	oom  bool
	err  error
}

// "." separates the parts of a resource name, so it cannot appear in an ID.
var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func (s *Spec) validate() error {
	if !idRE.MatchString(s.Session) || !idRE.MatchString(s.Agent) {
		return errors.New("session and agent must be 1 to 64 letters, digits, hyphens or underscores")
	}
	if len(s.Workload) > 256 || strings.ContainsFunc(s.Workload, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("invalid workload name")
	}
	if s.Policy == nil {
		return errors.New("a policy is required")
	}
	// The engine reads zero as "no limit". A policy means it literally.
	l := s.Policy.Limits
	if l.CPUs < 0.01 || l.MemoryBytes < 16*mib || l.PIDs < 4 || l.WorkspaceBytes < 1*mib {
		return errors.New("policy limits leave no room to run a worker (cpus, memory_bytes, pids, workspace_bytes)")
	}
	if s.Policy.Workspace != "rw" && s.Policy.Workspace != "ro" {
		return fmt.Errorf("unknown workspace mode %.20q", s.Policy.Workspace)
	}
	if s.Image == "" || s.Image[0] == '-' || strings.ContainsAny(s.Image, " \t\r\n?#%") {
		return errors.New("an image is required")
	}
	if len(s.Init.Argv) == 0 {
		return errors.New("an agent command is required")
	}
	if (s.ManagedDir == "") != (len(s.Managed) == 0) {
		return errors.New("managed files and their directory go together")
	}
	if d := s.ManagedDir; d != "" {
		if !path.IsAbs(d) || path.Clean(d) != d || strings.ContainsAny(d, ",\"\n") {
			return errors.New("invalid managed directory")
		}
		for _, own := range []string{api.WorkspaceDir, api.WorkerHome, api.SocketDir, "/tmp", "/proc", "/sys", "/dev", "/usr", "/bin", "/lib"} {
			if within(d, own) || within(own, d) {
				return fmt.Errorf("managed directory overlaps %s", own)
			}
		}
	}
	for name := range s.Managed {
		if name == "." || path.Clean(name) != name || !filepath.IsLocal(name) {
			return fmt.Errorf("unsafe managed file path %.100q", name)
		}
	}
	if n := s.LabNetwork; n != "" && (!idRE.MatchString(n) || n == "host" || n == "none") {
		return errors.New("invalid laboratory network")
	}
	if s.LabNetwork != "" && s.Policy.Environment != "laboratory" {
		return errors.New("a laboratory network needs a laboratory policy")
	}
	return nil
}

func within(p, dir string) bool {
	return dir == "/" || p == dir || strings.HasPrefix(p, dir+"/")
}

func (u *Unit) name(role string) string {
	return "sg." + u.e.Owner + "." + u.s.Session + "." + u.s.Agent + "." + role
}

func (u *Unit) labels(role string) []string {
	return []string{
		"--label", labelOwner + "=" + u.e.Owner,
		"--label", labelSession + "=" + u.s.Session,
		"--label", labelAgent + "=" + u.s.Agent,
		"--label", labelRole + "=" + role,
		"--label", labelWorkload + "=" + u.s.Workload,
	}
}

// confined is what every container of a unit has in common.
func (u *Unit) confined(name, role, user, network string, memory int64, pids int, cpus float64) []string {
	mem := strconv.FormatInt(memory, 10)
	return append([]string{
		"--name", name,
		"--pull", "never",
		"--network", network,
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", user,
		"--memory", mem, "--memory-swap", mem, // equal, so no swap
		"--pids-limit", strconv.Itoa(pids),
		"--cpus", strconv.FormatFloat(cpus, 'f', 2, 64),
		"--ulimit", "core=0:0",
		"--ulimit", "nofile=65536:65536",
		"--log-driver", "none",
		"--restart", "no",
	}, u.labels(role)...)
}

func volume(name, dst string, readOnly bool) []string {
	m := "type=volume,src=" + name + ",dst=" + dst + ",volume-nocopy"
	if readOnly {
		m += ",readonly"
	}
	return []string{"--mount", m}
}

func uid(id int) string { return fmt.Sprintf("%d:%d", id, id) }

// workerArgs confines anything that runs the agent or the agent's code.
func (u *Unit) workerArgs(name, role string, workspaceRO bool) []string {
	l := u.s.Policy.Limits
	scratch := min(max(l.MemoryBytes/4, 16*mib), 1024*mib)
	args := u.confined(name, role, uid(api.WorkerUID), "none", l.MemoryBytes, l.PIDs, u.cpus)
	// Toolchains build programs in /tmp and in caches in the home directory and
	// run them. An agent that can write to its workspace can do so in any case.
	exec := "exec"
	if u.s.Policy.Workspace == "ro" {
		exec = "noexec"
	}
	args = append(args,
		"--hostname", "worker",
		"--ipc", "private", "--shm-size", strconv.FormatInt(min(scratch, 64*mib), 10),
		"--tmpfs", fmt.Sprintf("/tmp:rw,%s,nosuid,nodev,size=%d,mode=1777", exec, scratch),
		"--tmpfs", fmt.Sprintf("%s:rw,%s,nosuid,nodev,size=%d,mode=0700,uid=%d,gid=%d", api.WorkerHome, exec, scratch, api.WorkerUID, api.WorkerUID),
		"--workdir", api.WorkspaceDir,
	)
	return append(args, volume(u.name(roleWorkspace), api.WorkspaceDir, workspaceRO)...)
}

// Provision creates the volumes, network, managed files, keeper and gateway.
// The gateway waits for its configuration on GatewayIO; reading MsgReady is
// left to the caller. On error everything that was created is removed.
func (e *Engine) Provision(ctx context.Context, s Spec) (_ *Unit, err error) {
	if err := errors.Join(e.checkOwner(), s.validate()); err != nil {
		return nil, fmt.Errorf("provision: %w", err)
	}
	if s.Init.Dir == "" {
		s.Init.Dir = api.WorkspaceDir
	}
	img, err := e.inspectImage(ctx, s.Image)
	if err != nil {
		return nil, fmt.Errorf("provision: worker image: %w", err)
	}
	gateway := img.Config.Labels[labelGateway]
	if gateway == "" {
		return nil, errors.New("provision: the worker image was not made by BuildImages")
	}
	var info engineInfo
	if err := e.get(ctx, "/info", nil, &info); err != nil {
		return nil, fmt.Errorf("provision: %w", err)
	}
	// Checked before anything is created, so that the clean-up below can only
	// ever touch this unit's own objects.
	if old, err := e.objects(ctx, s.Session, s.Agent); err != nil {
		return nil, fmt.Errorf("provision: %w", err)
	} else if len(old) > 0 {
		return nil, errors.New("provision: this session and agent already exist on the engine")
	}
	u := &Unit{e: e, s: s, cpus: min(s.Policy.Limits.CPUs, float64(info.NCPU))}

	// A cancelled docker command can leave the engine still creating, so each
	// step runs to its end and cancellation is honoured between steps.
	step, cancel := context.WithTimeout(context.WithoutCancel(ctx), createTimeout)
	defer cancel()
	defer func() {
		if err != nil {
			err = fmt.Errorf("provision: %w", err)
			if terr := u.Teardown(context.WithoutCancel(ctx), false); terr != nil {
				err = errors.Join(err, terr)
			}
		}
	}()
	steps := []func(context.Context) error{
		func(c context.Context) error {
			return u.tmpfsVolume(c, roleWorkspace, s.Policy.Limits.WorkspaceBytes, api.WorkerUID, "0700")
		},
		func(c context.Context) error { return u.tmpfsVolume(c, roleSocket, 1*mib, api.GatewayUID, "0755") },
	}
	if s.ManagedDir != "" {
		steps = append(steps, u.installManaged)
	}
	if s.LabNetwork == "" {
		steps = append(steps, u.createNetwork)
	}
	if err := parallel(len(steps), func(i int) error { return steps[i](step) }); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err = parallel(2, func(i int) error {
		if i == 0 {
			return u.startKeeper(step)
		}
		return u.startGateway(step, gateway)
	})
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

// tmpfsVolume is a volume with a hard size limit. Its content exists only
// while a container that mounts it runs.
func (u *Unit) tmpfsVolume(ctx context.Context, role string, size int64, owner int, mode string) error {
	inodes := max(size/4096, 1024)
	opts := fmt.Sprintf("o=size=%d,nr_inodes=%d,uid=%d,gid=%d,mode=%s,nosuid,nodev", size, inodes, owner, owner, mode)
	args := append([]string{"volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", opts}, u.labels(role)...)
	_, err := u.e.run(ctx, nil, append(args, u.name(role))...)
	return err
}

func (u *Unit) createNetwork(ctx context.Context) error {
	args := append([]string{"network", "create", "--driver", "bridge", "--opt", "com.docker.network.bridge.enable_icc=false"}, u.labels(roleNetwork)...)
	_, err := u.e.run(ctx, nil, append(args, u.name(roleNetwork))...)
	return err
}

func (u *Unit) installManaged(ctx context.Context) error {
	args := append([]string{"volume", "create"}, u.labels(roleManaged)...)
	if _, err := u.e.run(ctx, nil, append(args, u.name(roleManaged))...); err != nil {
		return err
	}
	files, err := tarFiles(u.s.Managed)
	if err != nil {
		return err
	}
	args = append([]string{"run", "--rm", "-i"}, u.confined(u.name(roleManaged), roleManaged, "0:0", "none", 128*mib, 32, 1)...)
	args = append(args, volume(u.name(roleManaged), "/managed", false)...)
	args = append(args, "--entrypoint", workerBin, u.s.Image, "keeper", "managed", "/managed")
	_, err = u.e.run(ctx, files, args...)
	return err
}

func (u *Unit) startKeeper(ctx context.Context) error {
	// Pages of a tmpfs count against whoever writes them, here the import.
	memory := u.s.Policy.Limits.WorkspaceBytes + keeperOverhead
	args := append([]string{"run", "--detach"}, u.confined(u.name(roleKeeper), roleKeeper, uid(api.WorkerUID), "none", memory, 128, u.cpus)...)
	args = append(args, "--hostname", "keeper", "--ipc", "none")
	args = append(args, volume(u.name(roleWorkspace), api.WorkspaceDir, false)...)
	args = append(args, "--entrypoint", workerBin, u.s.Image, "keeper", "hold")
	_, err := u.e.run(ctx, nil, args...)
	return err
}

func (u *Unit) startGateway(ctx context.Context, image string) error {
	name, network := u.name(roleGateway), u.s.LabNetwork
	if network == "" {
		network = u.name(roleNetwork)
	}
	args := append([]string{"create", "--interactive"}, u.confined(name, roleGateway, uid(api.GatewayUID), network, 512*mib, 256, max(1, u.cpus))...)
	args = append(args, "--hostname", "gateway", "--ipc", "none")
	args = append(args, volume(u.name(roleSocket), api.SocketDir, false)...)
	if _, err := u.e.run(ctx, nil, append(args, image)...); err != nil {
		return err
	}

	// The attached client outlives ctx. Its own process group keeps a Ctrl-C
	// in the terminal from ending the gateway before the controller does.
	cmd := u.e.Cmd(context.WithoutCancel(ctx), "start", "--attach", "--interactive", name)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	errw := &tail{max: 2048}
	cmd.Stdout, cmd.Stderr = w, errw
	err = cmd.Start()
	w.Close()
	if err != nil {
		r.Close()
		return err
	}
	u.gwIn, u.gwOut, u.gwDone = in, r, make(chan struct{})
	go func() { cmd.Wait(); close(u.gwDone) }()
	if err := u.e.awaitRunning(ctx, name, u.gwDone); err != nil {
		in.Close()
		select {
		case <-u.gwDone: // only now is errw complete
			err = fmt.Errorf("%w: %s", err, errw)
		case <-time.After(time.Second):
		}
		return fmt.Errorf("gateway: %w", err)
	}
	return nil
}

// awaitRunning waits until the container runs, or its client ends first.
func (e *Engine) awaitRunning(ctx context.Context, name string, clientDone <-chan struct{}) error {
	for {
		c, err := e.inspect(ctx, name)
		if err != nil {
			return err
		}
		if c.State.Running {
			return nil
		}
		if c.State.Status != "created" {
			return fmt.Errorf("the container stopped at once with status %d", c.State.ExitCode)
		}
		select {
		case <-clientDone:
			return fmt.Errorf("the container did not start: %.300s", c.State.Error)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// GatewayIO returns the gateway's stdin and stdout. Closing stdin makes the
// gateway, and then the worker, stop.
func (u *Unit) GatewayIO() (io.WriteCloser, io.Reader) { return u.gwIn, u.gwOut }

func (u *Unit) keeper(ctx context.Context, stdin io.Reader, stdout io.Writer, verb string) (stderr string, err error) {
	args := []string{"exec"}
	if stdin != nil {
		args = append(args, "--interactive")
	}
	cmd := u.e.Cmd(ctx, append(args, u.name(roleKeeper), workerBin, "keeper", verb)...)
	errw := &tail{max: 8 * mib}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, errw
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %.1000s", verb, err, errw.String())
	}
	return errw.String(), nil
}

// Import fills the empty workspace and records it as one git commit.
func (u *Unit) Import(ctx context.Context, tar io.Reader) error {
	_, err := u.keeper(ctx, tar, io.Discard, "import")
	return err
}

// Export writes the workspace as a tar without its .git. Special files and
// symlinks that leave the workspace are left out; Skipped lists them.
func (u *Unit) Export(ctx context.Context, w io.Writer) error {
	stderr, err := u.keeper(ctx, nil, w, "export")
	if err != nil {
		return err
	}
	var report struct{ Skipped []string }
	if err := json.Unmarshal([]byte(stderr), &report); err != nil {
		return errors.New("export: the keeper sent no report")
	}
	u.mu.Lock()
	u.skipped = report.Skipped
	u.mu.Unlock()
	return nil
}

// Skipped returns up to 1000 paths that the last Export left out.
func (u *Unit) Skipped() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.skipped
}

// StartWorker starts the worker's init, which holds the agent back until the
// gateway passes on the release. The returned container is running, so an
// observer can attach to it first. With TTY set, in must be a terminal.
func (u *Unit) StartWorker(ctx context.Context, in io.Reader, out, errw io.Writer) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.worker != nil {
		return "", errors.New("start worker: already started")
	}
	config, err := json.Marshal(u.s.Init)
	if err != nil {
		return "", fmt.Errorf("start worker: %w", err)
	}
	if len(config) > maxInit {
		return "", errors.New("start worker: the task and environment are too large; put long instructions in a file in the repository")
	}
	name := u.name(roleWorker)
	args := append([]string{"create"}, u.workerArgs(name, roleWorker, u.s.Policy.Workspace == "ro")...)
	args = append(args, volume(u.name(roleSocket), api.SocketDir, true)...)
	if u.s.ManagedDir != "" {
		args = append(args, volume(u.name(roleManaged), u.s.ManagedDir, true)...)
	}
	if in != nil {
		args = append(args, "--interactive")
	}
	if u.s.TTY {
		args = append(args, "--tty")
	}
	// The configuration holds credentials and the task. Every local user can
	// read a process's arguments, so it goes over stdin into the environment of
	// the worker's init, which the agent cannot read.
	args = append(args, "--env-file", "/dev/stdin", "--entrypoint", workerBin, u.s.Image, "init")
	step, cancel := context.WithTimeout(context.WithoutCancel(ctx), createTimeout)
	defer cancel()
	id, err := u.e.run(step, initEnvFile(config), args...)
	if err != nil {
		return "", fmt.Errorf("start worker: %w", err)
	}

	start := []string{"start", "--attach"}
	if in != nil {
		start = append(start, "--interactive")
	}
	// The default detach keys would let a keystroke abandon a live agent.
	cmd := u.e.Cmd(context.WithoutCancel(ctx), append(start, "--detach-keys", "ctrl-^,ctrl-^,ctrl-]", id)...)
	cmd.Stdout, cmd.Stderr = out, errw
	if f, ok := in.(*os.File); ok && u.s.TTY {
		cmd.Stdin = f // the client needs the terminal itself, and the foreground
	} else {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if in != nil {
			pipe, err := cmd.StdinPipe()
			if err != nil {
				return "", fmt.Errorf("start worker: %w", err)
			}
			// Not cmd.Stdin: Wait would then block on a reader that never ends.
			go func() { io.Copy(pipe, in); pipe.Close() }()
		}
	}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start worker: %w", err)
	}
	x := &exit{done: make(chan struct{})}
	clientDone := make(chan struct{})
	go func() {
		cmd.Wait()
		close(clientDone)
		x.code, x.oom, x.err = u.e.result(id)
		close(x.done)
	}()
	u.worker = x
	if err := u.e.awaitRunning(step, id, clientDone); err != nil {
		return "", errors.Join(fmt.Errorf("start worker: %w", err), u.e.kill(step, name))
	}
	if u.killed.Load() || ctx.Err() != nil {
		return "", errors.Join(errors.New("start worker: cancelled"), u.e.kill(step, name))
	}
	return id, nil
}

// initEnvFile splits JSON, which has no line breaks, over numbered variables.
// The docker client rejects a line that is not valid UTF-8, so no character is
// cut in two.
func initEnvFile(config []byte) io.Reader {
	var b bytes.Buffer
	for i := 0; len(config) > 0; i++ {
		n := min(len(config), initChunk)
		for n < len(config) && !utf8.RuneStart(config[n]) {
			n--
		}
		fmt.Fprintf(&b, "%s%d=%s\n", initEnv, i, config[:n])
		config = config[n:]
	}
	return &b
}

// result waits for the container itself, because an attached client can end
// early, and asks the engine how it ended.
func (e *Engine) result(id string) (code int, oom bool, err error) {
	ctx := context.Background()
	if err := e.call(ctx, http.MethodPost, "/containers/"+id+"/wait", nil, &struct{}{}); err != nil {
		return -1, false, fmt.Errorf("wait: %w", err)
	}
	c, err := e.inspect(ctx, id)
	if err != nil {
		return -1, false, fmt.Errorf("wait: %w", err)
	}
	if c.State.Status == "created" {
		return -1, false, errors.New("wait: the container never ran")
	}
	return c.State.ExitCode, c.State.OOMKilled, nil
}

// Wait returns when no process of the worker remains. oom means that the
// kernel killed at least one of its processes for exceeding the memory limit.
func (u *Unit) Wait() (code int, oom bool, err error) {
	u.mu.Lock()
	x := u.worker
	u.mu.Unlock()
	if x == nil {
		return -1, false, errors.New("wait: the worker was not started")
	}
	<-x.done
	return x.code, x.oom, x.err
}

// Suspend freezes every process of the worker.
func (u *Unit) Suspend(ctx context.Context) error { return u.pause(ctx, "pause", true) }

func (u *Unit) Resume(ctx context.Context) error { return u.pause(ctx, "unpause", false) }

func (u *Unit) pause(ctx context.Context, verb string, want bool) error {
	name := u.name(roleWorker)
	err := u.e.call(ctx, http.MethodPost, "/containers/"+name+"/"+verb, nil, nil)
	if err != nil {
		if c, ierr := u.e.inspect(ctx, name); ierr == nil && c.State.Running && c.State.Paused == want {
			return nil
		}
		return fmt.Errorf("%s: %w", verb, err)
	}
	return nil
}

func (u *Unit) KillWorker(ctx context.Context) error {
	u.killed.Store(true) // a StartWorker in progress sees this and stops
	return u.e.kill(ctx, u.name(roleWorker))
}

// Stats samples the worker. Once it has ended the engine reports nothing more,
// so the last sample is returned, or an error if there never was one.
func (u *Unit) Stats(ctx context.Context) (*Stats, error) {
	var c struct {
		CPU struct {
			Usage struct {
				Total uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
		} `json:"cpu_stats"`
		Memory struct {
			Usage int64 `json:"usage"`
		} `json:"memory_stats"`
		PIDs struct {
			Current int `json:"current"`
		} `json:"pids_stats"`
	}
	q := url.Values{"stream": {"false"}, "one-shot": {"true"}}
	err := u.e.get(ctx, "/containers/"+u.name(roleWorker)+"/stats", q, &c)
	if err != nil && !isStatus(err, http.StatusNotFound) {
		return nil, fmt.Errorf("stats: %w", err)
	}
	var out strings.Builder
	if _, err := u.keeper(ctx, nil, &out, "usage"); err != nil {
		return nil, fmt.Errorf("stats: %w", err)
	}
	var du struct{ Used int64 }
	if err := json.Unmarshal([]byte(out.String()), &du); err != nil {
		return nil, fmt.Errorf("stats: %w", err)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if c.PIDs.Current > 0 { // a live container has at least its init
		u.peak.CPUSeconds = max(u.peak.CPUSeconds, float64(c.CPU.Usage.Total)/1e9)
		u.peak.MemoryPeak = max(u.peak.MemoryPeak, c.Memory.Usage)
		u.peak.PIDs = c.PIDs.Current
	} else if u.peak.PIDs == 0 {
		return nil, errors.New("stats: the worker ended before it was measured")
	}
	u.peak.WorkspaceUsed = du.Used
	s := u.peak
	return &s, nil
}

// RunCheck runs argv in a fresh container that has the worker's limits, a
// writable workspace and neither the gateway socket nor any token.
func (u *Unit) RunCheck(ctx context.Context, argv []string, out io.Writer) (int, error) {
	if len(argv) == 0 || argv[0] == "" {
		return -1, errors.New("check: a command is required")
	}
	if u.s.Policy == nil {
		return -1, errors.New("check: a reopened unit has no limits to run under")
	}
	name := u.name(api.NewID("check-"))
	args := append([]string{"create"}, u.workerArgs(name, roleCheck, false)...)
	args = append(args, "--init", "--env", "HOME="+api.WorkerHome, "--env", "LANG=C.UTF-8",
		"--entrypoint", argv[0], u.s.Image)
	step := context.WithoutCancel(ctx)
	cctx, cancel := context.WithTimeout(step, createTimeout)
	defer cancel()
	if _, err := u.e.run(cctx, nil, append(args, argv[1:]...)...); err != nil {
		return -1, fmt.Errorf("check: %w", err)
	}
	defer func() {
		rctx, cancel := context.WithTimeout(step, 30*time.Second)
		defer cancel()
		u.e.call(rctx, http.MethodDelete, "/containers/"+name, url.Values{"force": {"1"}, "v": {"1"}}, nil) // Teardown catches a failure
	}()
	cmd := u.e.Cmd(step, "start", "--attach", name)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return -1, fmt.Errorf("check: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		c, ierr := u.e.inspect(step, name)
		if ierr != nil {
			return -1, fmt.Errorf("check: %w", ierr)
		}
		var exitErr *exec.ExitError
		if c.State.Status != "exited" || err != nil && !errors.As(err, &exitErr) {
			return -1, fmt.Errorf("check: the command did not run: %.300s", c.State.Error)
		}
		return c.State.ExitCode, nil
	case <-ctx.Done():
		kctx, cancel := context.WithTimeout(step, 30*time.Second)
		defer cancel()
		kerr := u.e.kill(kctx, name)
		if kerr != nil {
			cmd.Process.Kill()
		}
		<-done // out is not written to after this returns
		return -1, errors.Join(fmt.Errorf("check: %w", ctx.Err()), kerr)
	}
}

// Teardown removes the unit. With keepWorkspace the keeper stays, and with it
// the workspace, until Engine.Remove.
func (u *Unit) Teardown(ctx context.Context, keepWorkspace bool) error {
	u.killed.Store(true)
	if u.gwIn != nil {
		u.gwIn.Close()
	}
	err := u.e.Remove(ctx, u.s.Session, u.s.Agent, keepWorkspace)
	if err != nil {
		return fmt.Errorf("teardown: %w", err)
	}
	return nil
}

// Reopen returns a unit that has only a keeper, to Export from after the
// controller that created it was lost.
func (e *Engine) Reopen(ctx context.Context, session, agent string) (*Unit, error) {
	u := &Unit{e: e, s: Spec{Session: session, Agent: agent}}
	if !idRE.MatchString(session) || !idRE.MatchString(agent) {
		return nil, errors.New("reopen: invalid session or agent")
	}
	if err := e.checkOwner(); err != nil {
		return nil, fmt.Errorf("reopen: %w", err)
	}
	c, err := e.inspect(ctx, u.name(roleKeeper))
	if err != nil {
		return nil, fmt.Errorf("reopen: %w", err)
	}
	l := c.Config.Labels
	if l[labelOwner] != e.Owner || l[labelSession] != session || l[labelAgent] != agent || l[labelRole] != roleKeeper || !c.State.Running {
		return nil, errors.New("reopen: the keeper is not running, so the workspace is gone")
	}
	u.s.Workload, u.s.Image = l[labelWorkload], c.Config.Image
	return u, nil
}
