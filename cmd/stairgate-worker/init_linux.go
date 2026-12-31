package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"stairgate/internal/api"
)

// releaseTimeout bounds the wait for the controller to finish its checks.
const releaseTimeout = 5 * time.Minute

// runInit is PID 1 of the worker. The container, and so every process in it,
// ends when this function's result is passed to os.Exit.
func runInit(args []string) int {
	// The agent runs as the same user. Without this it could attach to init.
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); e != 0 {
		return notStarted(e)
	}
	if os.Getpid() != 1 {
		return notStarted(errors.New("init must be PID 1")) // kill(-1) must never run elsewhere
	}
	if len(args) != 0 {
		return notStarted(errors.New("init takes no arguments"))
	}
	var cfg api.InitConfig
	if err := json.Unmarshal(initConfig(), &cfg); err != nil || len(cfg.Argv) == 0 {
		return notStarted(errors.New("invalid init configuration"))
	}
	sigs := make(chan os.Signal, 64)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGWINCH, syscall.SIGUSR1, syscall.SIGUSR2)
	if err := shedSignals(); err != nil {
		return notStarted(err)
	}
	spareThreads(8)

	if err := writeFiles(api.WorkerHome, cfg.Files); err != nil {
		return notStarted(err)
	}
	ln, err := net.Listen("tcp", api.WorkerProxy)
	if err != nil {
		return notStarted(err)
	}
	go serveProxy(ln)

	lines := make(chan string)
	go readInitStream(lines)
	if err := awaitRelease(lines, sigs); err != nil {
		return notStarted(err)
	}

	pid, err := startAgent(&cfg)
	if err != nil {
		return notStarted(err)
	}
	exited := make(chan syscall.WaitStatus, 1)
	go reap(pid, exited)

	tick := time.NewTicker(watchTick)
	defer tick.Stop()
	var dog watchdog
	dog.beat(time.Now())
	for {
		select {
		case _, ok := <-lines:
			if !ok {
				return gatewayLost("the connection closed")
			}
			dog.beat(time.Now())
		case now := <-tick.C:
			if dog.tick(now) {
				return gatewayLost("no heartbeat")
			}
		case s := <-sigs:
			syscall.Kill(-pid, s.(syscall.Signal))
		case ws := <-exited:
			if n := countOthers(); n > 0 {
				fmt.Fprintf(os.Stderr, "stairgate: killed %d processes that the agent left running\n", n)
			}
			killAll()
			if ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			return ws.ExitStatus()
		}
	}
}

// initConfig joins the numbered variables that the controller's side sets. The
// agent cannot read them: init is not dumpable and passes on none of its own
// environment.
func initConfig() []byte {
	var b []byte
	for i := 0; ; i++ {
		part, ok := os.LookupEnv("STAIRGATE_INIT_" + strconv.Itoa(i))
		if !ok {
			return b
		}
		b = append(b, part...)
	}
}

// shedSignals removes the Go runtime's handlers for the signals it treats as
// its own crash. The kernel drops such a signal when it is sent to PID 1 from
// inside the container and no handler exists. With the handlers in place, a
// SIGSEGV from the agent would end init with status 2, which looks like the
// agent's own. signal.Notify cannot do this: it misses signals sent with
// sigqueue. A genuine fault in init still kills it, by signal.
//
// All other signals must keep their handlers, which do nothing. The runtime
// blocks them in some threads, and the kernel does not protect PID 1 from a
// fatal signal that is blocked and has no handler.
func shedSignals() error {
	var defaultAction [64]byte // struct sigaction, all zero: SIG_DFL
	for _, sig := range []syscall.Signal{syscall.SIGILL, syscall.SIGTRAP, syscall.SIGABRT, syscall.SIGBUS, syscall.SIGFPE,
		syscall.SIGSEGV, syscall.SIGSTKFLT, syscall.SIGSYS} {
		_, _, e := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&defaultAction)), 0, 8, 0, 0)
		if e != 0 {
			return fmt.Errorf("signal %d: %w", int(sig), e)
		}
	}
	return nil
}

// spareThreads leaves n idle threads for the runtime to reuse. Without them an
// agent that uses up the container's process limit could make the runtime fail
// to create a thread, which is fatal to init.
func spareThreads(n int) {
	var ready, done sync.WaitGroup
	ready.Add(n)
	for range n {
		done.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			ready.Done()
			ready.Wait() // all n hold a thread of their own at this point
		})
	}
	done.Wait()
}

func notStarted(err error) int {
	fmt.Fprintln(os.Stderr, "stairgate: the agent was not started:", err)
	return api.ExitNeverStarted
}

func gatewayLost(why string) int {
	killAll()
	fmt.Fprintf(os.Stderr, "stairgate: gateway lost (%s), worker terminated\n", why)
	return api.ExitGatewayLost
}

// readInitStream sends every line of the init stream and closes the channel
// when the stream ends. Only the first connection may be retried.
func readInitStream(lines chan<- string) {
	defer close(lines)
	client := newClient(0)
	var resp *http.Response
	for deadline := time.Now().Add(api.HeartbeatTimeout); ; time.Sleep(50 * time.Millisecond) {
		var err error
		if resp, err = client.Get(controlURL("init")); err == nil {
			if resp.StatusCode == http.StatusOK {
				break
			}
			resp.Body.Close()
		}
		if time.Now().After(deadline) {
			return
		}
	}
	defer resp.Body.Close()
	r := bufio.NewReaderSize(resp.Body, 256)
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return
		}
		lines <- strings.TrimSpace(string(line))
	}
}

func awaitRelease(lines <-chan string, sigs <-chan os.Signal) error {
	timeout := time.After(releaseTimeout)
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				return errors.New("the gateway is not available")
			}
			if line == "release" {
				return nil
			}
		case s := <-sigs:
			if s == syscall.SIGINT || s == syscall.SIGTERM {
				return errors.New("terminated before release")
			}
		case <-timeout:
			return errors.New("the controller never released it")
		}
	}
}

func startAgent(cfg *api.InitConfig) (pid int, err error) {
	dir := cfg.Dir
	if dir == "" {
		dir = api.WorkspaceDir
	}
	if err := os.Chdir(dir); err != nil {
		return 0, err
	}
	os.Setenv("PATH", cfg.Env["PATH"])
	bin, err := exec.LookPath(cfg.Argv[0])
	if err != nil {
		return 0, err
	}
	env := make([]string, 0, len(cfg.Env))
	for k, v := range cfg.Env {
		env = append(env, k+"="+v)
	}
	var pgrp int32
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, 0, syscall.TIOCGPGRP, uintptr(unsafe.Pointer(&pgrp)))
	return syscall.ForkExec(bin, cfg.Argv, &syscall.ProcAttr{
		Env:   env,
		Files: []uintptr{0, 1, 2},
		Sys:   &syscall.SysProcAttr{Setpgid: true, Foreground: e == 0, Ctty: 0},
	})
}

// reap collects every orphan in the container and reports the agent's status.
func reap(agent int, exited chan<- syscall.WaitStatus) {
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WUNTRACED, nil)
		switch {
		case err == syscall.EINTR:
		case err != nil: // no children; new orphans may still arrive
			time.Sleep(5 * time.Millisecond)
		case pid == agent && ws.Stopped():
			syscall.Kill(-agent, syscall.SIGCONT) // no shell exists to resume a Ctrl-Z
		case pid == agent:
			exited <- ws
		}
	}
}

// killAll returns once no other process remains, or after a bounded wait for
// processes stuck in the kernel, which the end of PID 1 then takes care of.
func killAll() {
	for range 500 {
		if syscall.Kill(-1, syscall.SIGKILL) == syscall.ESRCH {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// countOthers counts live processes other than init.
func countOthers() (n int) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == 1 {
			continue
		}
		stat, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// The state follows the command name, which can itself contain ")".
		i := strings.LastIndexByte(string(stat), ')')
		if i >= 0 && i+2 < len(stat) && stat[i+2] != 'Z' && stat[i+2] != 'X' {
			n++
		}
	}
	return n
}
