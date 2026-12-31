package workers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// vmNameRE bounds the length too: the VM manager puts the name in the path of
// a unix socket. The bare profile "stairgate" can never be produced.
var vmNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,22}[a-z0-9])?$`)

const (
	vmPrefix = "stairgate-"
	gib      = 1 << 30
)

func colima(ctx context.Context, configDir string, args ...string) (*exec.Cmd, error) {
	if _, err := exec.LookPath("colima"); err != nil {
		return nil, errors.New("vm: the policy requires a dedicated virtual machine and colima is not installed; install it, or choose a policy with container isolation")
	}
	cmd := exec.CommandContext(ctx, "colima", args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "TMPDIR=" + os.Getenv("TMPDIR"), "USER=" + os.Getenv("USER")}
	for _, k := range []string{"COLIMA_HOME", "COLIMA_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "LIMA_HOME"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	if configDir != "" {
		cmd.Env = append(cmd.Env, "DOCKER_CONFIG="+configDir)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, nil
}

func vmExists(ctx context.Context, profile string) (bool, error) {
	cmd, err := colima(ctx, "", "list", "--json")
	if err != nil {
		return false, err
	}
	out, err := cmd.Output()
	if err != nil {
		return false, fmt.Errorf("vm: colima list: %w", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		var p struct{ Name string }
		if err := json.Unmarshal(sc.Bytes(), &p); err != nil {
			return false, errors.New("vm: colima list gave unexpected output")
		}
		if strings.EqualFold(p.Name, profile) {
			return true, nil
		}
	}
	return false, sc.Err()
}

// StartVM creates the Colima profile "stairgate-<name>", which must not exist
// yet, and connects to its engine. The VM has no host mounts and no forwarded
// SSH agent. Colima still relays ports that listen on the VM's own loopback to
// the host's loopback; no StairGate container shares that network namespace.
// stop deletes the VM and everything in it.
func StartVM(ctx context.Context, name string, cpus int, memory int64, configDir string, log io.Writer) (e *Engine, stop func(context.Context) error, err error) {
	if !vmNameRE.MatchString(name) {
		return nil, nil, errors.New("vm: a name has 1 to 24 lower-case letters, digits or inner hyphens")
	}
	if cpus < 1 || memory < gib {
		return nil, nil, errors.New("vm: at least one CPU and 1 GiB of memory are required")
	}
	if err := checkConfigDir(configDir); err != nil {
		return nil, nil, err
	}
	profile := vmPrefix + name
	if exists, err := vmExists(ctx, profile); err != nil {
		return nil, nil, err
	} else if exists {
		return nil, nil, fmt.Errorf("vm: the profile %s already exists", profile)
	}
	stop = func(ctx context.Context) error { return DeleteVM(ctx, name) }
	defer func() {
		if err != nil {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			err = errors.Join(err, stop(dctx))
			e, stop = nil, nil
		}
	}()

	cmd, err := colima(ctx, configDir, "start", "--profile", profile,
		"--runtime", "docker", "--vm-type", "vz",
		"--cpus", strconv.Itoa(cpus), "--memory", strconv.FormatFloat(float64(memory)/gib, 'f', 2, 64),
		"--template=false", "--save-config=false", "--activate=false",
		"--ssh-config=false", "--ssh-agent=false", "--mount", "none", "--port-forwarder", "none")
	if err != nil {
		return nil, nil, err
	}
	errw := &tail{max: 2048}
	w := io.MultiWriter(log, errw)
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("vm: colima start: %w: %s", err, errw)
	}
	if cmd, err = colima(ctx, configDir, "status", "--profile", profile, "--json"); err != nil {
		return nil, nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, fmt.Errorf("vm: colima status: %w", err)
	}
	var st struct {
		Socket string `json:"docker_socket"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, nil, errors.New("vm: colima status gave unexpected output")
	}
	if e, err = Connect(ctx, st.Socket, configDir); err != nil {
		return nil, nil, err
	}
	return e, stop, nil
}

// DeleteVM deletes the profile "stairgate-<name>" with its disk. It succeeds
// if the profile does not exist.
func DeleteVM(ctx context.Context, name string) error {
	if !vmNameRE.MatchString(name) {
		return errors.New("vm: not a name that StairGate creates")
	}
	profile := vmPrefix + name
	exists, err := vmExists(ctx, profile)
	if err != nil || !exists {
		return err
	}
	// A forced delete alone leaves the VM's ssh connection process behind on
	// the host. If the stop fails, the delete still ends the VM.
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if cmd, err := colima(sctx, "", "stop", "--profile", profile); err != nil {
		return err
	} else {
		cmd.Run()
	}
	cmd, err := colima(ctx, "", "delete", "--force", "--data", "--profile", profile)
	if err != nil {
		return err
	}
	errw := &tail{max: 2048}
	cmd.Stdout, cmd.Stderr = errw, errw
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("vm: colima delete: %w: %s", err, errw)
	}
	if exists, err = vmExists(ctx, profile); err == nil && exists {
		err = errors.New("vm: colima still lists the profile after deleting it")
	}
	return err
}
