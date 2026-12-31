// Command stairgate is the operator's interface to the controller.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"

	"stairgate/internal/api"
	"stairgate/internal/controller"
)

// Exit codes are part of the interface. See docs/guide.md.
const (
	exitOK          = 0
	exitFailure     = 1
	exitUsage       = 2
	exitDenied      = 3
	exitApproval    = 4
	exitLimit       = 5
	exitTask        = 6
	exitTerminated  = 7
	exitEnforcement = 8
	exitIntegrity   = 9
)

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func withCode(code int, format string, args ...any) error {
	return &exitError{code, fmt.Errorf(format, args...)}
}

type command struct {
	name, args, help string
	run              func(*app, []string) error
}

// app carries what every command needs.
type app struct {
	ctx  context.Context
	json bool
	out  io.Writer // always a safeWriter: file names, reasons and events come from agents
	home *controller.Home
}

var commands []command

func init() { // breaks the initialisation cycle through usage
	commands = []command{
		{"setup", "[--no-claude] [--no-chatgpt]", "do init, engine start and both logins in one go", cmdSetup},
		{"init", "", "create the controller's state directory", cmdInit},
		{"doctor", "", "check the host, the engine and the configuration", cmdDoctor},
		{"engine", "start|stop", "manage the dedicated worker VM", cmdEngine},
		{"login", "claude|chatgpt", "sign in with your own plan", cmdLogin},
		{"logout", "claude|chatgpt", "remove that login", cmdLogout},
		{"register", "repo|runtime|list ...", "register repositories and agent runtimes", cmdRegister},
		{"policy", "validate|explain|simulate|suggest ...", "work with policies", cmdPolicy},
		{"run", "RUNTIME|--workload FILE [flags] [-- TASK]", "run one agent or a workload", cmdRun},
		{"status", "[SESSION]", "show sessions", cmdStatus},
		{"agents", "list", "list active agents", cmdAgents},
		{"events", "SESSION [flags]", "read audit events", cmdEvents},
		{"audit", "SESSION|--all", "verify audit log integrity", cmdAudit},
		{"report", "SESSION [--format markdown|json]", "write a session report", cmdReport},
		{"export", "SESSION", "write verified events as JSON lines", cmdExport},
		{"approvers", "list|add NAME|remove NAME", "manage approver keys", cmdApprovers},
		{"approvals", "list|request ...", "list or open approval requests", cmdApprovals},
		{"approve", "REQUEST --as NAME", "sign an approval", cmdApprove},
		{"deny", "REQUEST", "refuse a request", cmdDeny},
		{"revoke", "REQUEST", "revoke an approval", cmdRevoke},
		{"apply", "SESSION [--as NAME] [--ack-deferred]", "show, approve and apply a session's patch", cmdApply},
		{"suspend", "SESSION|--workload ID", "pause an agent", cmdControl("suspend")},
		{"resume", "SESSION|--workload ID", "continue a paused agent", cmdControl("resume")},
		{"network", "off|on SESSION", "cut or restore an agent's network", cmdNetwork},
		{"revoke-credentials", "SESSION", "make the gateway forget its credentials", cmdControl("revoke-credentials")},
		{"kill", "SESSION|--workload ID|--all [--quarantine]", "terminate agents", cmdKill},
		{"reconcile", "", "clean up after a controller that died", cmdReconcile},
		{"prune", "[--older-than DAYS]", "delete evidence past its retention period", cmdPrune},
		{"test", "[flags]", "run the acceptance suite against the real engine", cmdTest},
		{"benchmark", "[flags]", "measure the cost of enforcement", cmdBenchmark},
		{"ui", "[--port N]", "serve the local management interface", cmdUI},
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: stairgate [--json] COMMAND")
	fmt.Fprintln(w)
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range commands {
		fmt.Fprintf(t, "  %s\t%s\t%s\n", c.name, c.args, c.help)
	}
	t.Flush()
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string) int {
	a := &app{ctx: ctx, out: safeWriter{os.Stdout}}
	// --json is accepted before or after the command, but never after "--",
	// where everything belongs to the task.
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		if args[i] == "--json" {
			a.json = true
			args = append(append([]string(nil), args[:i]...), args[i+1:]...)
			i--
		}
	}
	if len(args) == 0 {
		usage(os.Stderr)
		return exitUsage
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage(os.Stdout)
		return exitOK
	}
	for _, c := range commands {
		if c.name != args[0] {
			continue
		}
		err := c.run(a, args[1:])
		if err == nil || errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		code := exitCode(err)
		if a.json {
			json.NewEncoder(os.Stderr).Encode(map[string]any{"error": err.Error(), "code": code})
		} else {
			fmt.Fprintln(os.Stderr, "stairgate:", api.Printable(err.Error()))
		}
		return code
	}
	fmt.Fprintf(os.Stderr, "stairgate: unknown command %q\n", args[0])
	return exitUsage
}

func exitCode(err error) int {
	var e *exitError
	switch {
	case errors.As(err, &e):
		return e.code
	case errors.Is(err, controller.ErrNeedsApproval):
		return exitApproval
	case errors.Is(err, controller.ErrDenied):
		return exitDenied
	}
	return exitFailure
}

func outcomeError(st *controller.State) error {
	code := map[controller.Outcome]int{controller.TaskFailed: exitTask, controller.ApprovalRequired: exitApproval,
		controller.LimitReached: exitLimit, controller.Terminated: exitTerminated, controller.EnforcementLost: exitEnforcement,
		controller.Interrupted: exitTerminated, controller.SetupFailed: exitFailure}[st.Outcome]
	if code == 0 {
		return nil
	}
	return withCode(code, "%s: %s: %s", st.Session, st.Outcome, st.Reason)
}

// open loads the controller's state directory once.
func (a *app) open() (*controller.Home, error) {
	if a.home != nil {
		return a.home, nil
	}
	dir, err := controller.Dir()
	if err != nil {
		return nil, err
	}
	a.home, err = controller.OpenHome(dir)
	return a.home, err
}

// print writes v as JSON, or calls text for people.
func (a *app) print(v any, text func(w io.Writer)) error {
	if a.json {
		e := json.NewEncoder(a.out)
		e.SetIndent("", "  ")
		return e.Encode(v)
	}
	t := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	text(t)
	return t.Flush()
}

func (a *app) logf(format string, args ...any) {
	fmt.Fprintln(os.Stderr, "stairgate:", api.Printable(fmt.Sprintf(format, args...)))
}

// safeWriter escapes characters that could drive a terminal. In JSON output
// they only occur inside strings, where the escapes mean the same thing.
type safeWriter struct{ w io.Writer }

func (s safeWriter) Write(b []byte) (int, error) {
	if _, err := io.WriteString(s.w, api.Printable(string(b))); err != nil {
		return 0, err
	}
	return len(b), nil
}

// parse accepts flags before and after positional arguments and returns the
// positionals. Everything after "--" is returned separately, untouched.
func parse(f *flag.FlagSet, args []string) (pos, rest []string, err error) {
	for i, a := range args {
		if a == "--" {
			args, rest = args[:i], args[i+1:]
			break
		}
	}
	f.SetOutput(os.Stderr)
	for {
		if err := f.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, nil, err
			}
			return nil, nil, &exitError{exitUsage, err}
		}
		if f.NArg() == 0 {
			return pos, rest, nil
		}
		pos, args = append(pos, f.Arg(0)), f.Args()[1:]
	}
}

func usageErr(format string, args ...any) error { return withCode(exitUsage, format, args...) }

func one(pos []string, what string) (string, error) {
	if len(pos) != 1 {
		return "", usageErr("expected exactly one %s", what)
	}
	return pos[0], nil
}

// operator names the person for the record. It is a label, not a proof of
// identity: approvals are proved by signatures.
func operator() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func short(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
