package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"stairgate/internal/api"
)

const maxBody = 1 << 20

var socketPath = api.SocketPath // replaced in tests

func newClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

func controlURL(verb string) string { return "http://stairgate" + api.ControlPrefix + verb }

func call(verb string, body []byte, timeout time.Duration) (status int, reply []byte, err error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, controlURL(verb), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := newClient(timeout).Do(req)
	if err != nil {
		return 0, nil, errors.New("the StairGate gateway cannot be reached")
	}
	defer resp.Body.Close()
	reply, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(reply) > maxBody {
		return 0, nil, errors.New("the StairGate gateway sent an unusable reply")
	}
	return resp.StatusCode, bytes.TrimSpace(reply), nil
}

type items []string

func (i *items) String() string     { return strings.Join(*i, ", ") }
func (i *items) Set(s string) error { *i = append(*i, s); return nil }

// parseCtl turns arguments into a control API call. A nil body means GET.
func parseCtl(args []string) (verb string, body any, err error) {
	if len(args) == 0 {
		return "", nil, errors.New("a verb is required")
	}
	verb = args[0]
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var req api.AgentRequest
	var rep api.AgentReport
	switch verb {
	case "policy", "status":
	case "request":
		fs.StringVar(&req.Op, "op", "", "")
		fs.StringVar(&req.Target, "target", "", "")
		fs.StringVar(&req.Reason, "reason", "", "")
	case "completion", "blocker", "terminate":
		fs.StringVar(&rep.Summary, "summary", "", "")
		fs.Var((*items)(&rep.Items), "item", "")
	default:
		return "", nil, fmt.Errorf("unknown verb %.40q", verb)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return "", nil, err
	}
	if fs.NArg() > 0 {
		return "", nil, fmt.Errorf("unexpected argument %.40q; quote text that contains spaces", fs.Arg(0))
	}
	switch verb {
	case "request":
		ops := []string{api.OpEgress, api.OpFile, api.OpCredential, api.OpBudget}
		if !slices.Contains(ops, req.Op) {
			return "", nil, fmt.Errorf("--op must be one of %s", strings.Join(ops, ", "))
		}
		if req.Target == "" || strings.TrimSpace(req.Reason) == "" {
			return "", nil, errors.New("--target and --reason are required; a person reads the reason")
		}
		if req.Op == api.OpEgress {
			if _, port, err := net.SplitHostPort(req.Target); err != nil || port == "" {
				return "", nil, errors.New("--target for egress must be host:port, for example registry.example.com:443")
			}
		}
		return verb, req, nil
	case "completion", "blocker", "terminate":
		if strings.TrimSpace(rep.Summary) == "" {
			return "", nil, errors.New("--summary is required")
		}
		return verb, rep, nil
	}
	return verb, nil, nil
}

func runCtl(args []string, out, errw io.Writer) int {
	fail := func(code int, msg string) int {
		json.NewEncoder(errw).Encode(map[string]string{"error": msg})
		return code
	}
	verb, body, err := parseCtl(args)
	if err != nil {
		return fail(2, err.Error()+"\n"+usage)
	}
	var data []byte
	if body != nil {
		if data, err = json.Marshal(body); err != nil {
			return fail(1, err.Error())
		}
	}
	status, reply, err := call(verb, data, time.Minute)
	if err != nil {
		return fail(1, err.Error())
	}
	valid := json.Valid(reply)
	if valid {
		fmt.Fprintf(out, "%s\n", reply)
	}
	switch {
	case status < 200 || status > 299:
		return fail(1, fmt.Sprintf("StairGate refused %s with status %d", verb, status))
	case len(reply) == 0:
		fmt.Fprintln(out, `{"status":"accepted"}`)
	case !valid:
		return fail(1, "StairGate sent a reply that is not JSON")
	}
	return 0
}

// runHook relays one Claude Code hook event. Exit code 2 makes Claude Code
// block the tool call, so every failure ends there.
func runHook(in io.Reader, out, errw io.Writer) int {
	block := func(msg string) int {
		fmt.Fprintln(errw, "StairGate blocked this action:", msg)
		return 2
	}
	input, err := io.ReadAll(io.LimitReader(in, maxBody+1))
	switch {
	case err != nil:
		return block("the hook input could not be read")
	case len(input) > maxBody:
		return block("the hook input is larger than 1 MiB")
	case !json.Valid(input):
		return block("the hook input is not JSON")
	}
	// Shorter than the hook timeout, so that a slow controller blocks too.
	status, reply, err := call("hook", input, 15*time.Second)
	if err != nil {
		return block(err.Error())
	}
	if status < 200 || status > 299 {
		return block(fmt.Sprintf("the controller refused it (status %d)", status))
	}
	if len(reply) == 0 || string(reply) == "null" {
		return 0
	}
	if reply[0] != '{' || !json.Valid(reply) {
		return block("the controller's reply was not understood")
	}
	if _, err := out.Write(reply); err != nil {
		return block("the reply could not be written")
	}
	return 0
}
