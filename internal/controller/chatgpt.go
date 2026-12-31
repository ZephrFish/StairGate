package controller

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// StairGate has a ChatGPT login of its own, made and refreshed by the host's
// Codex. The operator's ~/.codex is never read: OpenAI warns that two users of one
// login invalidate each other's refresh token. Only the short-lived access
// token goes to a gateway, and nothing of the login goes to a worker.

func (h *Home) chatgptDir() string { return h.path("chatgpt") }

const loginHint = "run stairgate login chatgpt"

// codex returns the host's Codex, confined to StairGate's login.
func (h *Home) codex(ctx context.Context, args ...string) (*exec.Cmd, error) {
	bin, err := exec.LookPath("codex")
	if err != nil {
		return nil, errors.New("signing in to ChatGPT needs the Codex CLI on this machine")
	}
	if err := os.MkdirAll(h.chatgptDir(), 0o700); err != nil {
		return nil, err
	}
	c := exec.CommandContext(ctx, bin, append([]string{"-c", `cli_auth_credentials_store="file"`}, args...)...)
	c.Dir = h.chatgptDir()
	for _, v := range os.Environ() { // an API key or token in the environment would take the place of the login
		if !strings.HasPrefix(v, "CODEX_") && !strings.HasPrefix(v, "OPENAI_") {
			c.Env = append(c.Env, v)
		}
	}
	c.Env = append(c.Env, "CODEX_HOME="+h.chatgptDir())
	return c, nil
}

// Login signs in to ChatGPT in the browser, or with a code on another device.
func (h *Home) Login(ctx context.Context, device bool) error {
	args := []string{"login"}
	if device {
		args = append(args, "--device-auth")
	}
	return h.withLogin(ctx, func() error {
		c, err := h.codex(ctx, args...)
		if err != nil {
			return err
		}
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			return fmt.Errorf("codex login: %w", err)
		}
		_, err = h.readLogin()
		return err
	})
}

// Logout removes the login and asks OpenAI to end it.
func (h *Home) Logout(ctx context.Context) error {
	return h.withLogin(ctx, func() error {
		c, err := h.codex(ctx, "logout")
		if err == nil {
			var out []byte
			if out, err = c.CombinedOutput(); err != nil {
				err = fmt.Errorf("codex logout: %w: %s", err, strings.TrimSpace(string(out)))
			}
		}
		return errors.Join(err, os.RemoveAll(h.chatgptDir()))
	})
}

// withLogin serialises use of the login across processes.
func (h *Home) withLogin(ctx context.Context, f func() error) error {
	l, err := os.OpenFile(h.path("run", "chatgpt.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer l.Close()
	for {
		err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f()
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("another stairgate command is using the ChatGPT login: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

type chatgptLogin struct {
	token, account string
	expires        time.Time
}

func (h *Home) readLogin() (*chatgptLogin, error) {
	p := filepath.Join(h.chatgptDir(), "auth.json")
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("not signed in to ChatGPT: " + loginHint)
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be a regular file with mode 0600", p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var a struct {
		Mode   string `json:"auth_mode"`
		Tokens struct {
			Access  string `json:"access_token"`
			Account string `json:"account_id"`
		} `json:"tokens"`
	}
	// Errors must not quote the file.
	if json.Unmarshal(b, &a) != nil {
		return nil, errors.New("the ChatGPT login is damaged: " + loginHint)
	}
	if a.Mode != "chatgpt" || a.Tokens.Access == "" {
		return nil, errors.New("the saved login is not a ChatGPT login: " + loginHint)
	}
	exp, err := jwtExpiry(a.Tokens.Access)
	if err != nil {
		return nil, errors.New("the ChatGPT token has no readable expiry: " + loginHint)
	}
	return &chatgptLogin{a.Tokens.Access, a.Tokens.Account, exp}, nil
}

// jwtExpiry reads a token's expiry. Its signature is for OpenAI to check.
func jwtExpiry(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, err
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(b, &c); err != nil || c.Exp <= 0 {
		return time.Time{}, errors.New("no expiry")
	}
	return time.Unix(c.Exp, 0), nil
}

// chatgptToken returns a token that lasts until the given time if one can be
// had. A gateway cannot replace its credential during a run.
func (h *Home) chatgptToken(ctx context.Context, until time.Time) (l *chatgptLogin, err error) {
	err = h.withLogin(ctx, func() error {
		if l, err = h.readLogin(); err != nil || l.expires.After(until) {
			return err
		}
		rerr := h.refreshLogin(ctx)
		if l, err = h.readLogin(); err != nil {
			return err
		}
		// What counts is what was saved: Codex may report an unrelated error.
		if time.Until(l.expires) < 5*time.Minute {
			return errors.Join(errors.New("the ChatGPT login has expired: "+loginHint), rerr)
		}
		return nil
	})
	return l, err
}

// refreshLogin has Codex refresh the login through its app server. OpenAI asks
// that nothing else calls the token endpoint. The caller cannot cut it short:
// killed between using the refresh token and saving the next, Codex would lose the
// login.
func (h *Home) refreshLogin(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	c, err := h.codex(ctx, "app-server")
	if err != nil {
		return err
	}
	in, err := c.StdinPipe()
	if err != nil {
		return err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	c.Cancel, c.WaitDelay = in.Close, 20*time.Second // the app server ends with its input
	if err := c.Start(); err != nil {
		return err
	}
	defer c.Wait()
	defer cancel()
	if _, err := io.WriteString(in, `{"id":1,"method":"initialize","params":{"clientInfo":{"name":"stairgate","version":"0.1.0"}}}
{"method":"initialized"}
{"id":2,"method":"account/read","params":{"refreshToken":true}}
`); err != nil {
		return err
	}
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var m struct {
			ID    int             `json:"id"`
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal(lines.Bytes(), &m) == nil && m.ID == 2 {
			if m.Error != nil {
				return errors.New("Codex could not refresh the ChatGPT login")
			}
			return nil
		}
	}
	return errors.New("Codex ended before it refreshed the ChatGPT login")
}
