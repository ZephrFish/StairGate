package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"stairgate/internal/adapters"
	"stairgate/internal/controller"
	"stairgate/internal/evidence"
)

// cmdSetup does everything a first run needs. Steps that are already done are
// skipped, so it can be repeated after a failure.
func cmdSetup(a *app, args []string) error {
	f := flag.NewFlagSet("setup", flag.ContinueOnError)
	noClaude := f.Bool("no-claude", false, "do not sign in to Claude")
	noChatGPT := f.Bool("no-chatgpt", false, "do not sign in to ChatGPT")
	pos, rest, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos)+len(rest) > 0 {
		return usageErr("usage: setup [--no-claude] [--no-chatgpt]")
	}
	dir, err := controller.Dir()
	if err != nil {
		return err
	}
	if _, err := controller.Init(dir); err != nil {
		return err
	}
	h, err := a.open()
	if err != nil {
		return err
	}
	if _, err := evidence.LoadOrCreateKey(h.KeyPath()); err != nil {
		return err
	}
	a.logf("1/4 state directory: %s", dir)

	need := []string{"docker", "git"}
	if h.Config.Engine.Host == "" {
		need = append(need, "colima")
	}
	var missing []string
	for _, t := range need {
		if _, err := exec.LookPath(t); err != nil {
			missing = append(missing, t)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("install %s first, then run setup again", strings.Join(missing, ", "))
	}
	if h.Config.Engine.Host != "" {
		a.logf("2/4 engine: %s, managed elsewhere", h.Config.Engine.Host)
	} else {
		a.logf("2/4 engine: starting the worker VM, which takes a few minutes the first time")
		if err := h.StartEngine(a.ctx, os.Stderr); err != nil {
			return fmt.Errorf("start the engine: %w", err)
		}
	}

	// One login failing must not cost the other.
	var failed []error
	login := func(step, name, tool, provider string, skip, ready bool, f func() error) {
		_, terr := exec.LookPath(tool)
		switch {
		case skip:
			a.logf("%s %s: skipped", step, name)
		case ready:
			a.logf("%s %s: ready, using auth_scheme %s", step, name, h.AuthScheme(provider))
		case terr != nil:
			a.logf("%s %s: skipped, because the %s command is not installed", step, name, tool)
		default:
			a.logf("%s %s: signing in", step, name)
			if err := f(); err != nil {
				a.logf("%s sign-in failed: %v", name, err)
				failed = append(failed, fmt.Errorf("%s sign-in failed: run stairgate login %s", name, strings.ToLower(name)))
			}
		}
	}
	works := func(provider string) bool {
		_, _, err := h.ProviderCredential(a.ctx, provider, time.Now())
		return err == nil
	}
	// An API key in the environment does not count: setup is for plans. Anything
	// the operator has configured does.
	p := h.Config.Provider
	chosen := p.AuthScheme != "x-api-key" || p.CredentialFile != "" || h.CanLoginClaude() != nil
	login("3/4", "Claude", "claude", adapters.Anthropic, *noClaude, chosen && works(adapters.Anthropic),
		func() error { return loginClaude(a, h) })
	if a.ctx.Err() != nil {
		return a.ctx.Err()
	}
	login("4/4", "ChatGPT", "codex", adapters.OpenAI, *noChatGPT, works(adapters.OpenAI),
		func() error {
			if s := h.AuthScheme(adapters.OpenAI); s != "chatgpt" {
				return fmt.Errorf("openai.auth_scheme is %s: provide that credential, or change it to chatgpt", s)
			}
			if !terminal() {
				return errNoTerminal
			}
			return h.Login(a.ctx, false)
		})
	if a.ctx.Err() != nil {
		return a.ctx.Err()
	}
	if err := cmdDoctor(a, nil); err != nil {
		failed = append(failed, err)
	}
	if len(failed) > 0 {
		return errors.Join(failed...)
	}
	a.logf(`ready: stairgate run claude --repo PATH -- "Describe this repository"`)
	return nil
}

var errNoTerminal = errors.New("signing in needs a terminal")

func terminal() bool {
	c := exec.Command("stty", "-g")
	c.Stdin = os.Stdin
	return c.Run() == nil
}

// loginClaude has Claude Code make a plan token and asks for it. Claude Code
// only shows it on the screen, so it has to be pasted.
func loginClaude(a *app, h *controller.Home) error {
	if err := h.CanLoginClaude(); err != nil {
		return err
	}
	bin, err := exec.LookPath("claude")
	if err != nil {
		return errors.New("signing in to Claude needs the Claude Code CLI on this machine")
	}
	if !terminal() {
		return errNoTerminal
	}
	c := exec.CommandContext(a.ctx, bin, "setup-token")
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("claude setup-token: %w", err)
	}
	for try := 1; ; try++ {
		token, err := readHidden(a.ctx, "Paste the token shown above (it stays hidden), then press Enter: ")
		if err != nil {
			return err
		}
		if err = h.SaveClaudeToken(token); err == nil {
			a.logf("saved. The token is valid for a year; stairgate logout claude forgets it")
			return nil
		}
		if try == 3 || a.ctx.Err() != nil {
			return err
		}
		a.logf("%v", err)
	}
}

// readHidden reads a secret from the terminal without showing it. A token
// copied from a narrow window has line breaks in it, so reading goes on until
// the input pauses, and white space is dropped.
func readHidden(ctx context.Context, prompt string) (string, error) {
	stty := func(args ...string) ([]byte, error) {
		c := exec.Command("stty", args...)
		c.Stdin = os.Stdin
		return c.Output()
	}
	saved, err := stty("-g")
	if err != nil {
		return "", errNoTerminal
	}
	defer fmt.Fprintln(os.Stderr)
	defer stty(strings.TrimSpace(string(saved)))
	// A read then returns nothing after 0.3 seconds without input.
	if _, err := stty("-echo", "-icanon", "min", "0", "time", "3"); err != nil {
		return "", errors.New("the terminal cannot hide input")
	}
	fmt.Fprint(os.Stderr, prompt)
	var got []byte
	entered := false
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		n, err := os.Stdin.Read(buf)
		if err != nil && err != io.EOF {
			return "", err
		}
		if n == 0 && entered {
			return strings.Join(strings.Fields(string(got)), ""), nil
		}
		for _, b := range buf[:n] {
			switch b {
			case 4: // Ctrl-D
				return "", errors.New("cancelled")
			case 8, 127:
				got = got[:max(0, len(got)-1)]
			case '\r', '\n':
				entered = entered || len(got) > 0
				got = append(got, '\n')
			default:
				got = append(got, b)
			}
		}
		if len(got) > 1<<16 {
			return "", errors.New("the input is too long")
		}
	}
}
