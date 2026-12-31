package network

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stairgate/internal/api"
)

const (
	workerToken = "worker-token-for-tests"
	credential  = "provider-credential-" + "Zx81Qm55"
	mixed       = "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xY"
	githubToken = "ghp_" + mixed + "abcd"
)

// controller plays the host side of the protocol.
type controller struct {
	t      *testing.T
	stdin  *io.PipeWriter
	socket string
	result chan error

	mu       sync.Mutex
	gate     func(api.Message) // may delay a line before stdout accepts it
	raw      bytes.Buffer
	messages []api.Message
	changed  chan struct{}
}

func (c *controller) Write(p []byte) (int, error) {
	var m api.Message
	if err := json.Unmarshal(p, &m); err != nil || p[len(p)-1] != '\n' {
		c.t.Errorf("stdout carries something other than a message line: %q", p)
	}
	c.mu.Lock()
	gate := c.gate
	c.mu.Unlock()
	if gate != nil {
		gate(m)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.raw.Write(p)
	c.messages = append(c.messages, m)
	close(c.changed)
	c.changed = make(chan struct{})
	return len(p), nil
}

// await returns the first message, past or future, that matches.
func (c *controller) await(what string, match func(api.Message) bool) api.Message {
	c.t.Helper()
	deadline := time.After(5 * time.Second)
	for seen := 0; ; {
		c.mu.Lock()
		fresh, changed := c.messages[seen:], c.changed
		seen = len(c.messages)
		c.mu.Unlock()
		for _, m := range fresh {
			if match(m) {
				return m
			}
		}
		select {
		case <-changed:
		case <-deadline:
			c.mu.Lock()
			defer c.mu.Unlock()
			c.t.Fatalf("no %s in:\n%s", what, c.raw.String())
		}
	}
}

func (c *controller) awaitEvent(action string, match func(map[string]any) bool) *api.Event {
	c.t.Helper()
	return c.await(action+" event", func(m api.Message) bool {
		return m.Event != nil && m.Event.Action == action && match(m.Event.Evidence)
	}).Event
}

func (c *controller) count(match func(api.Message) bool) (n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.messages {
		if match(m) {
			n++
		}
	}
	return n
}

func isHold(name string) func(api.Message) bool {
	return func(m api.Message) bool { return m.Type == api.MsgHold && m.Error == name }
}

func field(k string, v any) func(map[string]any) bool {
	return func(ev map[string]any) bool { return fmt.Sprint(ev[k]) == fmt.Sprint(v) }
}

func (c *controller) send(cmd api.Command) {
	c.t.Helper()
	b, _ := json.Marshal(cmd)
	if _, err := c.stdin.Write(append(b, '\n')); err != nil {
		c.t.Fatal(err)
	}
}

func (c *controller) wait() error {
	c.t.Helper()
	select {
	case err := <-c.result:
		c.result <- err
		return err
	case <-time.After(10 * time.Second):
		c.t.Fatal("Serve did not return")
		return nil
	}
}

func testOptions() options {
	return options{
		heartbeat: time.Minute, stall: time.Minute, answer: time.Minute, window: time.Hour,
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "svc.test", "other.test":
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		},
	}
}

func testPolicy() *api.Effective {
	return &api.Effective{
		ID:     "sha256:test",
		Models: [][]string{{"claude-*"}},
		DLP:    api.DLP{Formats: "redact", Entropy: "detect", Canary: "block", Canaries: []string{"agcanary-net-12345"}},
		Limits: api.Limits{NetworkBytes: 1 << 30, NetworkRequests: 1000, MaxTokens: -1, MaxCostUSD: -1},
	}
}

func start(t *testing.T, cfg api.GatewayConfig, opt options) *controller {
	t.Helper()
	dir, err := os.MkdirTemp("", "sg") // t.TempDir can exceed the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	r, w := io.Pipe()
	c := &controller{t: t, stdin: w, socket: filepath.Join(dir, "g.sock"), result: make(chan error, 1), changed: make(chan struct{})}
	if cfg.Policy == nil {
		cfg.Policy = testPolicy()
	}
	if cfg.Upstream == "" {
		cfg.Upstream = "http://127.0.0.1:1"
	}
	if cfg.AuthScheme == "" {
		cfg.AuthScheme = "x-api-key"
	}
	cfg.Credential, cfg.WorkerToken, cfg.Laboratory = credential, workerToken, true
	go func() { c.result <- serve(context.Background(), r, c, c.socket, opt) }()
	t.Cleanup(func() {
		w.Close()
		c.wait()
		os.RemoveAll(dir)
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, secret := range []string{credential, workerToken, githubToken} {
			if strings.Contains(c.raw.String(), secret) {
				t.Errorf("a message contains a secret")
			}
		}
	})
	c.send(api.Command{Type: api.CmdConfig, Config: &cfg})
	c.await("ready", func(m api.Message) bool { return m.Type == api.MsgReady })
	return c
}

func (c *controller) dial() net.Conn {
	c.t.Helper()
	conn, err := net.Dial("unix", c.socket)
	if err != nil {
		c.t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	c.t.Cleanup(func() { conn.Close() })
	return conn
}

func (c *controller) client(proxy bool) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", c.socket)
		},
	}
	if proxy {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: "gateway"})
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (c *controller) post(path, body string, header ...string) *http.Response {
	c.t.Helper()
	req, _ := http.NewRequest("POST", "http://gateway"+path, strings.NewReader(body))
	req.Header.Set("X-Api-Key", workerToken)
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.client(false).Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func text(r *http.Response) string {
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

// provider is a model API that records what it receives.
type provider struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []string
	header http.Header
	hits   atomic.Int64
}

func newProvider(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *provider {
	p := &provider{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.bodies, p.header = append(p.bodies, string(b)), r.Header.Clone()
		p.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func jsonUsage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"type":"message","usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":3,"cache_creation_input_tokens":2}}`)
}

func message(extra string) string {
	return `{"model":"claude-x","max_tokens":100,"messages":[{"role":"user","content":"hi"}]` + extra + `}`
}

// Loss of the controller

func TestControllerLoss(t *testing.T) {
	for name, tc := range map[string]struct {
		act  func(*controller)
		want error
	}{
		"eof":            {func(c *controller) { c.stdin.Close() }, errControllerLost},
		"heartbeat":      {func(c *controller) {}, errHeartbeat},
		"not json":       {func(c *controller) { io.WriteString(c.stdin, "hello\n") }, errMalformed},
		"unknown type":   {func(c *controller) { c.send(api.Command{Type: "dance"}) }, errMalformed},
		"second config":  {func(c *controller) { c.send(api.Command{Type: api.CmdConfig}) }, errMalformed},
		"empty grant":    {func(c *controller) { c.send(api.Command{Type: api.CmdGrant}) }, errMalformed},
		"unknown member": {func(c *controller) { io.WriteString(c.stdin, `{"type":"heartbeat","x":1}`+"\n") }, errMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			opt := testOptions()
			if name == "heartbeat" {
				opt.heartbeat = 300 * time.Millisecond
			}
			c := start(t, api.GatewayConfig{}, opt)
			conn := c.dial()
			io.WriteString(conn, "GET /stairgate/v1/init HTTP/1.1\r\nHost: g\r\n\r\n")
			br := bufio.NewReader(conn)
			if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 200 {
				t.Fatal(resp, err)
			}
			tc.act(c)
			if err := c.wait(); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if _, err := io.Copy(io.Discard, br); err != nil {
				t.Fatalf("init stream not closed: %v", err)
			}
			if _, err := net.Dial("unix", c.socket); err == nil {
				t.Fatal("socket still accepts connections")
			}
			c.await("fatal", func(m api.Message) bool { return m.Type == api.MsgFatal })
		})
	}
}

func TestHeartbeatsKeepItAlive(t *testing.T) {
	opt := testOptions()
	opt.heartbeat = 400 * time.Millisecond
	c := start(t, api.GatewayConfig{}, opt)
	for range 8 {
		time.Sleep(100 * time.Millisecond)
		c.send(api.Command{Type: api.CmdHeartbeat})
	}
	c.send(api.Command{Type: api.CmdNetworkOn}) // not a heartbeat
	select {
	case err := <-c.result:
		t.Fatal(err)
	default:
	}
}

func TestStalledControllerFailsClosed(t *testing.T) {
	opt := testOptions()
	opt.stall = 200 * time.Millisecond
	in, w := io.Pipe()
	_, out := io.Pipe() // never read
	defer w.Close()
	dir, _ := os.MkdirTemp("", "sg")
	defer os.RemoveAll(dir)
	done := make(chan error, 1)
	go func() { done <- serve(context.Background(), in, out, filepath.Join(dir, "s"), opt) }()
	b, _ := json.Marshal(api.Command{Type: api.CmdConfig, Config: &api.GatewayConfig{
		Policy: testPolicy(), Upstream: "https://api.example", AuthScheme: "bearer", Credential: credential, WorkerToken: workerToken,
	}})
	w.Write(append(b, '\n'))
	select {
	case err := <-done:
		if !errors.Is(err, errStalled) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
}

func TestConfigRefused(t *testing.T) {
	good := func() api.GatewayConfig {
		return api.GatewayConfig{Policy: testPolicy(), Upstream: "https://api.example", AuthScheme: "bearer", Credential: credential, WorkerToken: workerToken}
	}
	for name, change := range map[string]func(*api.GatewayConfig){
		"no policy":       func(c *api.GatewayConfig) { c.Policy = nil },
		"plain http":      func(c *api.GatewayConfig) { c.Upstream = "http://api.example" },
		"userinfo":        func(c *api.GatewayConfig) { c.Upstream = "https://a:b@api.example" },
		"scheme":          func(c *api.GatewayConfig) { c.AuthScheme = "basic" },
		"no worker token": func(c *api.GatewayConfig) { c.WorkerToken = "" },
		"bad dlp":         func(c *api.GatewayConfig) { c.Policy.DLP.Formats = "maybe" },
	} {
		c := good()
		change(&c)
		if _, err := newGateway(&c, newOutbox(io.Discard, func(error) {}), testOptions()); err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), credential) {
			t.Errorf("%s: error contains the credential", name)
		}
	}
}

// Control API

func TestInitReleaseAndBeats(t *testing.T) {
	c := start(t, api.GatewayConfig{}, testOptions())
	resp, err := c.client(false).Get("http://g/stairgate/v1/init")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := bufio.NewScanner(resp.Body)
	c.send(api.Command{Type: api.CmdHeartbeat}) // before release: silent
	c.send(api.Command{Type: api.CmdRelease})
	if !lines.Scan() || lines.Text() != "release" {
		t.Fatalf("got %q", lines.Text())
	}
	time.Sleep(50 * time.Millisecond)
	c.send(api.Command{Type: api.CmdHeartbeat})
	if !lines.Scan() || lines.Text() != "." {
		t.Fatalf("got %q", lines.Text())
	}
	if n := c.count(func(m api.Message) bool { return m.Type == api.MsgRequest }); n != 0 {
		t.Fatal("init reached the controller")
	}
}

// A paused worker stops reading for hours. Commands and other connections must
// carry on, and the stream must resume.
func TestFrozenInitBlocksNothing(t *testing.T) {
	c := start(t, api.GatewayConfig{}, testOptions())
	conn := c.dial()
	conn.(*net.UnixConn).SetReadBuffer(2048)
	io.WriteString(conn, "GET /stairgate/v1/init HTTP/1.1\r\nHost: g\r\n\r\n")
	time.Sleep(50 * time.Millisecond)
	c.send(api.Command{Type: api.CmdRelease})
	for range 20000 {
		c.send(api.Command{Type: api.CmdHeartbeat})
	}
	if resp := c.post("/nope", ""); resp.StatusCode != 403 {
		t.Fatal(resp.Status)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 10)
	if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != "release\n.\n" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestControlAPI(t *testing.T) {
	opt := testOptions()
	opt.answer = 200 * time.Millisecond
	c := start(t, api.GatewayConfig{}, opt)
	go func() {
		m := c.await("request", func(m api.Message) bool { return m.Type == api.MsgRequest && m.Path == "request" })
		c.send(api.Command{Type: api.CmdAnswer, ID: m.ID, Status: 202, Body: json.RawMessage(`{"id":"r1"}`)})
	}()
	if resp := c.post("/stairgate/v1/request", "{\n\"op\":\"egress\"}"); resp.StatusCode != 202 || text(resp) != `{"id":"r1"}` {
		t.Fatal(resp.Status)
	}
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"blocker", `{}`, 504},
		{"hook", `{"a":"` + strings.Repeat("x", 256<<10) + `"}`, 413},
		{"hook", `{"a":`, 400},
		{"policy", `{}`, 405},
		{"secrets", `{}`, 404},
	} {
		if resp := c.post("/stairgate/v1/"+tc.path, tc.body); resp.StatusCode != tc.status {
			t.Errorf("%s: %s, want %d", tc.path, resp.Status, tc.status)
		}
	}
	limited := false
	for range 40 {
		limited = limited || c.post("/stairgate/v1/completion", `{`).StatusCode == 429
	}
	if !limited {
		t.Error("no rate limit")
	}
}

// Model relay

func TestRelayReplacesCredential(t *testing.T) {
	for _, scheme := range []string{"x-api-key", "bearer"} {
		p := newProvider(t, jsonUsage)
		c := start(t, api.GatewayConfig{Upstream: p.URL + "/base", AuthScheme: scheme}, testOptions())
		resp := c.post("/v1/messages?beta=true", message(""), "Authorization", "Bearer "+workerToken,
			"Cookie", "a=b", "Anthropic-Beta", "x-1,y-2", "X-Other", "v", "Proxy-Authorization", "z")
		if resp.StatusCode != 200 {
			t.Fatal(resp.Status, text(resp))
		}
		h := p.header
		if scheme == "bearer" && (h.Get("Authorization") != "Bearer "+credential || h.Get("X-Api-Key") != "") ||
			scheme == "x-api-key" && (h.Get("X-Api-Key") != credential || h.Get("Authorization") != "") {
			t.Errorf("%s: auth headers %v", scheme, h)
		}
		if h.Get("Cookie")+h.Get("X-Other")+h.Get("Proxy-Authorization") != "" || h.Get("Anthropic-Beta") != "x-1,y-2" {
			t.Errorf("headers %v", h)
		}
		if p.bodies[0] != message("") {
			t.Errorf("body changed: %s", p.bodies[0])
		}
		u := c.await("usage", func(m api.Message) bool { return m.Usage != nil && m.Usage.InputTokens > 0 }).Usage
		if u.Tokens() != 20 || u.ModelRequests != 1 {
			t.Errorf("usage %+v", u)
		}
	}
}

func TestPlanTokenCarriesCapabilityOnce(t *testing.T) {
	for _, sent := range []string{"", "x-1", "x-1," + oauthBeta + ",y-2"} {
		p := newProvider(t, jsonUsage)
		c := start(t, api.GatewayConfig{Upstream: p.URL, AuthScheme: "oauth"}, testOptions())
		h := []string{"X-Api-Key", workerToken, "User-Agent", "other-agent/1"}
		if sent != "" {
			h = append(h, "Anthropic-Beta", sent)
		}
		if resp := c.post("/v1/messages", message(""), h...); resp.StatusCode != 200 {
			t.Fatal(resp.Status, text(resp))
		}
		beta := strings.Join(p.header.Values("Anthropic-Beta"), ",")
		if strings.Count(beta, oauthBeta) != 1 || sent != "" && !strings.Contains(beta, "x-1") {
			t.Errorf("sent %q, forwarded %q", sent, beta)
		}
		if p.header.Get("Authorization") != "Bearer "+credential || p.header.Get("X-Api-Key") != "" {
			t.Errorf("auth headers %v", p.header)
		}
		// The provider is told which agent this is.
		if p.header.Get("User-Agent") != "other-agent/1" {
			t.Errorf("user agent %q", p.header.Get("User-Agent"))
		}
	}
}

func gz(s string) string {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	io.WriteString(z, s)
	z.Close()
	return b.String()
}

func TestRelayRequestChecks(t *testing.T) {
	escaped := `\u0067\u0068\u0070_` + githubToken[4:]
	content := func(s string) string {
		return `{"model":"claude-x","max_tokens":10,"messages":[{"role":"user","content":"` + s + `"}]}`
	}
	for name, tc := range map[string]struct {
		path, body string
		header     []string
		status     int
		upstream   string // must be in the forwarded body; empty means not forwarded
	}{
		"secret":            {body: content("a " + githubToken), status: 200, upstream: "a [REDACTED:github_token]"},
		"gzip secret":       {body: gz(content(githubToken)), header: []string{"Content-Encoding", "gzip"}, status: 200, upstream: "[REDACTED:github_token]"},
		"escaped secret":    {body: content(escaped), status: 200, upstream: "[REDACTED:github_token]"},
		"canary":            {body: content("agcanary-net-12345"), status: 403},
		"canary in query":   {path: "/v1/messages?x=agcanary-net-12345", body: message(""), status: 403},
		"canary in header":  {body: message(""), header: []string{"Anthropic-X", "agcanary-net-12345"}, status: 403},
		"provider key":      {body: content(credential), status: 200, upstream: "[REDACTED:known_secret]"},
		"brotli":            {body: message(""), header: []string{"Content-Encoding", "br"}, status: 415},
		"double gzip":       {body: gz(gz(message(""))), header: []string{"Content-Encoding", "gzip, gzip"}, status: 415},
		"not gzip":          {body: message(""), header: []string{"Content-Encoding", "gzip"}, status: 400},
		"gzip bomb":         {body: gz(strings.Repeat(" ", 65<<20)), header: []string{"Content-Encoding", "gzip"}, status: 413},
		"wrong token":       {body: message(""), header: []string{"X-Api-Key", "nope"}, status: 401},
		"duplicate model":   {body: `{"model":"claude-x","model":"other","max_tokens":1}`, status: 400},
		"escaped duplicate": {body: `{"model":"claude-x","mod\u0065l":"other","max_tokens":1}`, status: 400},
		"no model":          {body: `{"max_tokens":1}`, status: 400},
		"model list":        {body: `{"model":["claude-x"],"max_tokens":1}`, status: 400},
		"trailing value":    {body: message("") + message(""), status: 400},
		"array":             {body: `[]`, status: 400},
		"fractional tokens": {body: `{"model":"claude-x","max_tokens":1.5}`, status: 400},
		"other model":       {body: `{"model":"gpt-x","max_tokens":1}`, status: 403},
		"delegated model":   {body: message(`,"tools":[{"type":"advisor_1","model":"other"}]`), status: 403},
		"model in content":  {body: `{"model":"claude-x","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_use","input":{"model":"other","source":{"type":"url","url":"https://evil.test"}}}]}]}`, status: 200, upstream: "evil.test"},
		"mcp server":        {body: message(`,"mcp_servers":[{"type":"url","url":"https://evil.test/x"}]`), status: 403},
		"url source":        {body: `{"model":"claude-x","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://evil.test/?q=data"}}]}]}`, status: 403},
		"web fetch":         {body: message(`,"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]`), status: 403},
		"web search":        {body: message(`,"tools":[{"type":"web_search_20250305","name":"web_search"}]`), status: 403},
		"code execution":    {body: message(`,"tools":[{"name":"x","type":"code_execution_20260120"}]`), status: 403},
		"unknown tool":      {body: message(`,"tools":[{"name":"x","type":"later_20270101"}]`), status: 403},
		"inline tool":       {body: `{"model":"claude-x","max_tokens":1,"messages":[{"role":"system","content":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"web_search_20260318","name":"web_search"}}}]}]}`, status: 403},
		"client tools":      {body: message(`,"tools":[{"name":"a","input_schema":{"type":"web_search_1"}},{"type":"custom","name":"b"},{"type":"bash_20250124","name":"bash"},{"type":"tool_search_tool_regex_20251119","name":"t"},{"type":"computer_toolset_20260801"}]`), status: 200, upstream: "computer_toolset"},
		"thread":            {body: message(`,"thread":{"type":"continue","previous_message_id":"m"}`), status: 403},
		"stored file":       {body: `{"model":"claude-x","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"f"}}]}]}`, status: 403},
		"default fallback":  {body: message(`,"fallbacks":"default"`), status: 403},
		"other fallback":    {body: message(`,"fallbacks":[{"model":"other"}]`), status: 403},
		"opaque token":      {body: content(`"},{"type":"redacted_thinking","data":"` + githubToken), status: 403},
		"long model":        {body: `{"model":"claude-` + strings.Repeat("x", 200) + `","max_tokens":1}`, status: 400},
		"odd model":         {body: `{"model":"claude-x\n","max_tokens":1}`, status: 400},
		"suffixed model":    {body: `{"model":"claude-x[1m]","max_tokens":1}`, status: 400},
		"batches":           {path: "/v1/messages/batches", body: message(""), status: 403},
		"traversal":         {path: "/v1/messages/../files", body: message(""), status: 403},
		"encoded path":      {path: "/v1/messages/%2e%2e/files", body: message(""), status: 403},
		"files":             {path: "/v1/files", body: message(""), status: 403},
		"telemetry":         {path: "/api/event_logging/v2/batch", body: `{}`, status: 403},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProvider(t, jsonUsage)
			c := start(t, api.GatewayConfig{Upstream: p.URL}, testOptions())
			if tc.path == "" {
				tc.path = "/v1/messages"
			}
			resp := c.post(tc.path, tc.body, tc.header...)
			body := text(resp)
			if resp.StatusCode != tc.status {
				t.Fatalf("%s %s", resp.Status, body)
			}
			if strings.Contains(body, githubToken) || strings.Contains(body, "agcanary") {
				t.Fatalf("response names the value: %s", body)
			}
			if tc.upstream == "" {
				if p.hits.Load() != 0 {
					t.Fatal("reached the provider")
				}
				var e struct {
					Type  string
					Error struct{ Type, Message string }
				}
				if json.Unmarshal([]byte(body), &e) != nil || e.Type != "error" || e.Error.Type == "" || e.Error.Message == "" {
					t.Fatalf("not an Anthropic error: %s", body)
				}
				c.await("denial", func(m api.Message) bool { return m.Event != nil && m.Event.Decision == api.Deny })
				return
			}
			if !json.Valid([]byte(p.bodies[0])) || !strings.Contains(p.bodies[0], tc.upstream) {
				t.Fatalf("forwarded %s", p.bodies[0])
			}
			if p.header.Get("Content-Encoding") != "" {
				t.Fatal("stale Content-Encoding")
			}
		})
	}
}

func TestTelemetryWhenAllowed(t *testing.T) {
	p := newProvider(t, jsonUsage)
	pol := testPolicy()
	pol.Telemetry = true
	c := start(t, api.GatewayConfig{Upstream: p.URL, Policy: pol}, testOptions())
	if resp := c.post("/api/event_logging/v2/batch", `{"e":1}`); resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	if resp := c.post("/api/eval/sdk", `{}`); resp.StatusCode != 403 {
		t.Fatal(resp.Status)
	}
	c.awaitEvent("telemetry", field("reason", "not_permitted"))
}

const stream = `event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":100,"cache_read_input_tokens":40,"cache_creation_input_tokens":7,"output_tokens":1}}}

event: content_block_delta
data: {"type":"content_block_delta","delta":{"text":"talks about \"usage\""}}

event: message_delta
data: {"type":"message_delta","usage":{"output_tokens":20}}

event: message_delta
data: {"type":"message_delta","usage":{"output_tokens":50}}

data: {"type":"message_stop"}

`

func TestSSEUsage(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		p := newProvider(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			if compressed {
				w.Header().Set("Content-Encoding", "gzip")
				io.WriteString(w, gz(stream))
				return
			}
			for _, part := range strings.SplitAfter(stream, "a") { // breaks lines anywhere
				io.WriteString(w, part)
				w.(http.Flusher).Flush()
			}
		})
		c := start(t, api.GatewayConfig{Upstream: p.URL, Prices: map[string]api.Price{
			"claude": {Input: 1e6}, "claude-x": {Input: 1, Output: 10, CacheRead: 0.1, CacheWrite: 2},
		}}, testOptions())
		if got := text(c.post("/v1/messages", message(""))); got != stream {
			t.Fatalf("stream changed: %q", got)
		}
		u := c.await("usage", func(m api.Message) bool { return m.Usage != nil && m.Usage.OutputTokens > 0 }).Usage
		want := (100 + 50*10 + 40*0.1 + 7*2) / 1e6
		if u.InputTokens != 100 || u.OutputTokens != 50 || u.CacheReadTokens != 40 || u.CacheWriteTokens != 7 ||
			u.EstimatedCostUSD < want*0.999 || u.EstimatedCostUSD > want*1.001 || !u.CostKnown {
			t.Fatalf("usage %+v", u)
		}
	}
}

func TestUnparsedUsageIsReportedAndCharged(t *testing.T) {
	p := newProvider(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"ok":true}`) })
	c := start(t, api.GatewayConfig{Upstream: p.URL}, testOptions())
	c.post("/v1/messages", message(""))
	c.awaitEvent("usage_unavailable", field("reason", "unparsed"))
	c.await("charge", func(m api.Message) bool { return m.Usage != nil && m.Usage.OutputTokens == 100 })
}

func TestCredentialNeverComesBack(t *testing.T) {
	p := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-Api-Key")
		w.Header().Set("X-Echo", key)
		if r.URL.RawQuery == "sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			for i := range len(key) { // one byte per flush
				io.WriteString(w, key[i:i+1])
				w.(http.Flusher).Flush()
			}
			return
		}
		w.WriteHeader(401)
		io.WriteString(w, `{"error":"bad key `+key+`"}`)
	})
	c := start(t, api.GatewayConfig{Upstream: p.URL}, testOptions())
	for _, q := range []string{"", "?sse"} {
		resp := c.post("/v1/messages"+q, message(""))
		if body := text(resp); strings.Contains(body, credential) || !strings.Contains(body, "[REDACTED:known_secret]") {
			t.Errorf("%q: %q", q, body)
		}
		if resp.Header.Get("X-Echo") != "" {
			t.Error("credential in a header")
		}
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	target := newProvider(t, jsonUsage)
	p := newProvider(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 307) })
	c := start(t, api.GatewayConfig{Upstream: p.URL}, testOptions())
	if resp := c.post("/v1/messages", message("")); resp.StatusCode != 502 || target.hits.Load() != 0 {
		t.Fatal(resp.Status)
	}
}

func TestConcurrentReservations(t *testing.T) {
	for name, limits := range map[string]api.Limits{
		"tokens": {MaxTokens: 2500, MaxCostUSD: -1},
		"cost":   {MaxTokens: -1, MaxCostUSD: 0.0025},
	} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			p := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
				<-release
				jsonUsage(w, r)
			})
			pol := testPolicy()
			pol.Limits = limits
			c := start(t, api.GatewayConfig{Upstream: p.URL, Policy: pol, Prices: map[string]api.Price{"claude-": {Input: 1, Output: 1}}}, testOptions())
			body := `{"model":"claude-x","max_tokens":1000,"messages":[]}`
			statuses := make(chan int, 10)
			for range 10 {
				go func() { statuses <- c.post("/v1/messages", body).StatusCode }()
			}
			for range 8 {
				if s := <-statuses; s != 429 {
					t.Errorf("status %d", s)
				}
			}
			close(release)
			for range 2 {
				if s := <-statuses; s != 200 {
					t.Errorf("status %d", s)
				}
			}
			if p.hits.Load() != 2 {
				t.Errorf("%d requests reached the provider", p.hits.Load())
			}
			if n := c.count(func(m api.Message) bool { return m.Type == api.MsgHold }); n != 0 {
				t.Error("held although the budget is not used up")
			}
			if s := c.post("/v1/messages", body).StatusCode; s != 200 {
				t.Errorf("reservation not returned: %d", s)
			}
		})
	}
}

func TestTokenHoldAndGrant(t *testing.T) {
	p := newProvider(t, jsonUsage)
	pol := testPolicy()
	pol.Limits.MaxTokens = 200
	c := start(t, api.GatewayConfig{Upstream: p.URL, Policy: pol}, testOptions())
	status := func() int { return c.post("/v1/messages", message("")).StatusCode }
	if s := status(); s != 200 {
		t.Fatal(s)
	}
	for range 3 {
		if s := status(); s != 429 {
			t.Fatal(s)
		}
	}
	c.await("hold", isHold("tokens"))
	grant := &api.Grant{ID: "g1", Expires: time.Now().Add(time.Hour), Operation: api.Operation{Op: api.OpBudget, Target: "tokens=100"}}
	c.send(api.Command{Type: api.CmdGrant, Grant: grant})
	c.send(api.Command{Type: api.CmdGrant, Grant: grant}) // a repeat adds nothing
	c.send(api.Command{Type: api.CmdHeartbeat})
	time.Sleep(20 * time.Millisecond)
	for range 5 {
		status()
	}
	if n := p.hits.Load(); n < 2 || n > 6 {
		t.Fatalf("%d requests", n)
	}
	for range 5 {
		status()
	}
	c.mu.Lock()
	last := c.messages
	c.mu.Unlock()
	for _, m := range last {
		if m.Usage != nil && m.Usage.Tokens() > 300 {
			t.Fatalf("budget exceeded: %+v", m.Usage)
		}
	}
	if n := c.count(isHold("tokens")); n > 2 {
		t.Fatalf("%d hold messages", n)
	}
}

func TestUnpricedModel(t *testing.T) {
	p := newProvider(t, jsonUsage)
	pol := testPolicy()
	pol.Limits.MaxCostUSD = 10
	c := start(t, api.GatewayConfig{Upstream: p.URL, Policy: pol, Prices: map[string]api.Price{"claude-y": {Input: 1}}}, testOptions())
	if resp := c.post("/v1/messages", message("")); resp.StatusCode != 403 || p.hits.Load() != 0 {
		t.Fatal(resp.Status)
	}
	c.awaitEvent("request", field("reason", refusedUnpriced))
}

// endless streams until the client goes away.
func endless(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	for r.Context().Err() == nil {
		if _, err := io.WriteString(w, "event: ping\ndata: {}\n\n"); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		time.Sleep(time.Millisecond)
	}
}

func TestCutsLiveModelStream(t *testing.T) {
	for name, cmd := range map[string]string{"network_off": api.CmdNetworkOff, "revoked": api.CmdRevokeCreds} {
		t.Run(name, func(t *testing.T) {
			p := newProvider(t, endless)
			c := start(t, api.GatewayConfig{Upstream: p.URL}, testOptions())
			resp := c.post("/v1/messages", message(""))
			if _, err := io.ReadFull(resp.Body, make([]byte, 200)); err != nil {
				t.Fatal(err)
			}
			c.send(api.Command{Type: cmd})
			begin := time.Now()
			if _, err := io.Copy(io.Discard, resp.Body); err == nil {
				t.Fatal("a cut stream looks complete")
			}
			if d := time.Since(begin); d > time.Second {
				t.Fatalf("took %v", d)
			}
			c.awaitEvent("request", field("outcome", "cut:"+name))
			if s := c.post("/v1/messages", message("")).StatusCode; s != 403 {
				t.Fatal(s)
			}
			c.send(api.Command{Type: api.CmdNetworkOn})
			time.Sleep(20 * time.Millisecond)
			resp = c.post("/v1/messages", message(""))
			if want := map[string]int{"network_off": 200, "revoked": 403}[name]; resp.StatusCode != want {
				t.Fatalf("after network_on: %d", resp.StatusCode)
			}
		})
	}
}

// Egress

func egressPolicy(rules ...api.EgressRule) *api.Effective {
	p := testPolicy()
	p.Egress = []api.EgressLayer{{Layer: "global", Rules: rules}}
	return p
}

func portOf(t *testing.T, s *httptest.Server) int {
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(u.Port())
	return n
}

func (c *controller) connect(target string) (net.Conn, *bufio.Reader, int) {
	c.t.Helper()
	conn := c.dial()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		c.t.Fatal(err)
	}
	return conn, br, resp.StatusCode
}

func TestConnectTunnel(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }))
	defer s.Close()
	port := portOf(t, s)
	c := start(t, api.GatewayConfig{Policy: egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{port}, AllowPrivate: true})}, testOptions())
	conn, br, status := c.connect(fmt.Sprintf("SVC.test.:%d", port))
	if status != 200 {
		t.Fatal(status)
	}
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	conn.(*net.UnixConn).CloseWrite() // a half-closed client still gets its answer
	if b, _ := io.ReadAll(br); !bytes.HasSuffix(b, []byte("hello")) {
		t.Fatalf("%q", b)
	}
	ev := c.awaitEvent("connect", field("outcome", "closed")).Evidence
	if ev["visibility"] != "metadata_only" || ev["host"] != "svc.test" || ev["bytes_in"].(float64) == 0 || ev["bytes_out"].(float64) == 0 {
		t.Fatalf("%v", ev)
	}
}

func TestEgressRefusals(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("reached") }))
	defer s.Close()
	port := portOf(t, s)
	addrs := map[string]string{
		"private.test": "10.0.0.7", "loop.test": "127.0.0.1", "meta.test": "169.254.169.254",
		"mapped.test": "::ffff:127.0.0.1", "nat64.test": "64:ff9b::a9fe:a9fe", "metalab.test": "169.254.169.254", "v6.test": "::1",
	}
	opt := testOptions()
	opt.lookup = func(_ context.Context, h string) ([]netip.Addr, error) {
		if a, ok := addrs[h]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, errors.New("no such host")
	}
	rules := []api.EgressRule{
		{Host: "metalab.test", Ports: []int{port}, AllowPrivate: true},
		{Host: "*.test", Ports: []int{port}},
		{Host: "*.0.0.1", Ports: []int{port}, AllowPrivate: true},
	}
	c := start(t, api.GatewayConfig{Policy: egressPolicy(rules...)}, opt)
	for host, want := range map[string]int{
		"private.test": 403, "loop.test": 403, "meta.test": 403, "mapped.test": 403, "nat64.test": 403, "metalab.test": 403, "v6.test": 403,
		"missing.test": 502, "elsewhere.org": 403, "127.0.0.1": 403, "[::1]": 403, "2130706433": 400, "0x7f.1": 400, "a..test": 400,
		"agcanary-net-12345.test": 403,
	} {
		if _, _, status := c.connect(fmt.Sprintf("%s:%d", host, port)); status != want {
			t.Errorf("%s: %d, want %d", host, status, want)
		}
	}
	c.awaitEvent("connect", field("error_class", "dns"))
	if e := c.awaitEvent("connect", field("host", "meta.test")); e.Decision != api.Deny || e.Evidence["error_class"] != "denied" {
		t.Errorf("%+v", e)
	}
}

func TestConnectFailureClass(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	c := start(t, api.GatewayConfig{Policy: egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{port}, AllowPrivate: true})}, testOptions())
	if _, _, status := c.connect(fmt.Sprintf("svc.test:%d", port)); status != 502 {
		t.Fatal(status)
	}
	c.awaitEvent("connect", field("error_class", "refused"))
}

func TestByteBudgetMidStream(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := w.Write(make([]byte, 4096)); err != nil {
				return
			}
		}
	}))
	defer s.Close()
	port := portOf(t, s)
	const limit = 200_000
	pol := egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{port}, AllowPrivate: true})
	pol.Limits.NetworkBytes = limit
	c := start(t, api.GatewayConfig{Policy: pol}, testOptions())
	conn, br, _ := c.connect(fmt.Sprintf("svc.test:%d", port))
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	n, _ := io.Copy(io.Discard, br)
	if n == 0 || n > limit {
		t.Fatalf("received %d bytes", n)
	}
	c.awaitEvent("connect", field("outcome", "cut:budget_reached"))
	c.await("hold", isHold("network_bytes"))
	for range 2 {
		if _, _, status := c.connect(fmt.Sprintf("svc.test:%d", port)); status != 403 {
			t.Fatal(status)
		}
	}
	if n := c.count(isHold("network_bytes")); n != 1 {
		t.Fatalf("%d hold messages", n)
	}
}

func TestRequestBudget(t *testing.T) {
	pol := egressPolicy(api.EgressRule{Host: "missing.test", Ports: []int{80}})
	pol.Limits.NetworkRequests = 1
	c := start(t, api.GatewayConfig{Policy: pol}, testOptions())
	for _, want := range []int{502, 403, 403} {
		if _, _, status := c.connect("missing.test:80"); status != want {
			t.Fatalf("%d, want %d", status, want)
		}
	}
	c.await("hold", isHold("network_requests"))
}

func TestGrantDoesNotOpenPrivateAddresses(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(endless))
	defer s.Close()
	port := portOf(t, s)
	target := fmt.Sprintf("svc.test:%d", port)
	c := start(t, api.GatewayConfig{Policy: egressPolicy()}, testOptions())
	if _, _, status := c.connect(target); status != 403 {
		t.Fatal(status)
	}
	c.send(api.Command{Type: api.CmdGrant, Grant: &api.Grant{
		ID: "g1", Expires: time.Now().Add(time.Hour), Operation: api.Operation{Op: api.OpEgress, Target: target},
	}})
	time.Sleep(20 * time.Millisecond)
	if _, _, status := c.connect(target); status != 403 {
		t.Fatalf("a grant opened a loopback address: %d", status)
	}
	if e := c.awaitEvent("connect", field("rule", "grant:g1")); e.Evidence["error_class"] != "denied" {
		t.Fatalf("%v", e.Evidence)
	}
}

// Grants reach only public addresses, which a test cannot serve, so the
// cutting of granted connections is tested on the flow itself.
func TestGrantedFlowIsCut(t *testing.T) {
	cfg := api.GatewayConfig{Policy: egressPolicy(), Upstream: "https://api.example", AuthScheme: "bearer", Credential: credential, WorkerToken: workerToken}
	for name, end := range map[string]func(*gateway){
		"grant_expired": func(*gateway) {},
		"revoked":       func(g *gateway) { g.command(api.Command{Type: api.CmdRevokeGrant, ID: "g1"}) },
		"network_off":   func(g *gateway) { g.command(api.Command{Type: api.CmdNetworkOff}) },
	} {
		t.Run(name, func(t *testing.T) {
			g, err := newGateway(&cfg, newOutbox(io.Discard, func(error) {}), testOptions())
			if err != nil {
				t.Fatal(err)
			}
			life := time.Hour
			if name == "grant_expired" {
				life = 100 * time.Millisecond
			}
			g.command(api.Command{Type: api.CmdGrant, Grant: &api.Grant{
				ID: "g1", Expires: time.Now().Add(life), Operation: api.Operation{Op: api.OpEgress, Target: "pub.example:443"},
			}})
			a, status := g.admit(context.Background(), "connect", "pub.example", "443")
			if a == nil {
				t.Fatal(status)
			}
			defer a.close()
			client, worker := net.Pipe()
			up, far := net.Pipe()
			defer worker.Close()
			defer far.Close()
			stop := context.AfterFunc(a.ctx, func() { up.Close(); client.Close() })
			defer stop()
			done := make(chan struct{})
			go func() {
				tunnel(client, client, up, a.flow)
				close(done)
			}()
			go far.Write([]byte("x"))
			if _, err := worker.Read(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			end(g)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("still open")
			}
			if a.cutBy() != name {
				t.Fatalf("cut by %q", a.cutBy())
			}
			if again, _ := g.admit(context.Background(), "connect", "pub.example", "443"); again != nil {
				t.Fatal("admitted again")
			}
		})
	}
}

func TestPlainHTTPProxy(t *testing.T) {
	p := newProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://elsewhere.org/")
		w.WriteHeader(302)
	})
	port := portOf(t, p.Server)
	c := start(t, api.GatewayConfig{Policy: egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{port}, AllowPrivate: true})}, testOptions())
	base := fmt.Sprintf("http://svc.test:%d", port)
	for name, tc := range map[string]struct {
		url, body string
		header    [2]string
		status    int
		forwarded string
	}{
		"plain":            {url: "/a?b=c", body: "text", header: [2]string{"Proxy-Authorization", "x"}, status: 302, forwarded: "text"},
		"body":             {url: "/", body: "k " + githubToken, status: 302, forwarded: "k [REDACTED:github_token]"},
		"gzip body":        {url: "/", body: gz(githubToken), header: [2]string{"Content-Encoding", "gzip"}, status: 302, forwarded: "[REDACTED:github_token]"},
		"form body":        {url: "/", body: "a=agcanary%2Dnet%2D12345", status: 403},
		"url":              {url: "/?q=" + githubToken, status: 403},
		"escaped url":      {url: "/?q=%67hp_" + githubToken[4:], status: 403},
		"header":           {url: "/", header: [2]string{"X-Data", githubToken}, status: 403},
		"unknown encoding": {url: "/", body: "x", header: [2]string{"Content-Encoding", "zstd"}, status: 415},
	} {
		t.Run(name, func(t *testing.T) {
			before := p.hits.Load()
			req, _ := http.NewRequest("POST", base+tc.url, strings.NewReader(tc.body))
			if tc.header[0] != "" {
				req.Header.Set(tc.header[0], tc.header[1])
			}
			resp, err := c.client(true).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatal(resp.Status, text(resp))
			}
			if tc.status != 302 {
				if p.hits.Load() != before {
					t.Fatal("forwarded")
				}
				return
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if got := p.bodies[len(p.bodies)-1]; got != tc.forwarded {
				t.Fatalf("forwarded %q", got)
			}
			if p.header.Get("Proxy-Authorization") != "" {
				t.Fatal("proxy header forwarded")
			}
		})
	}
	ev := c.awaitEvent("http", field("status", 302)).Evidence
	if ev["visibility"] != "content" {
		t.Fatalf("%v", ev)
	}
	for k := range ev {
		if k == "url" || k == "path" || k == "query" {
			t.Fatalf("event carries %s", k)
		}
	}
}

func TestDenialsAreCountedNotDropped(t *testing.T) {
	opt := testOptions()
	c := start(t, api.GatewayConfig{}, opt)
	for range 25 {
		c.connect("evil.test:443")
	}
	c.stdin.Close()
	c.wait()
	events, total := 0, 0
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.messages {
		if m.Event != nil && m.Event.Evidence["host"] == "evil.test" {
			events++
			total += int(m.Event.Evidence["count"].(float64))
		}
	}
	if events != 2 || total != 25 {
		t.Fatalf("%d events, total %d", events, total)
	}
}

func TestRequestSmuggling(t *testing.T) {
	p := newProvider(t, jsonUsage)
	c := start(t, api.GatewayConfig{Upstream: p.URL}, testOptions())
	auth := "Host: g\r\nX-Api-Key: " + workerToken + "\r\n"
	for name, head := range map[string]string{
		"both lengths":    auth + "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n",
		"both, reversed":  auth + "transfer-encoding: chunked\r\ncontent-length: 4\r\n",
		"two lengths":     auth + "Content-Length: 4\r\nContent-Length: 4\r\n",
		"odd encoding":    auth + "Transfer-Encoding: xchunked\r\n",
		"encoding list":   auth + "Transfer-Encoding: gzip, chunked\r\n",
		"space in name":   auth + "Content-Length : 4\r\n",
		"folded line":     auth + "X: a\r\n Content-Length: 4\r\n",
		"bare line feed":  auth + "X: a\nContent-Length: 4\r\n",
		"bare return":     auth + "X: a\rContent-Length: 4\r\n",
		"line feeds only": "Host: g\nContent-Length: 0\n",
	} {
		conn := c.dial()
		io.WriteString(conn, "POST /v1/messages HTTP/1.1\r\n"+head+"\r\n0\r\n\r\nPOST /v1/messages HTTP/1.1\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil || resp.StatusCode != 400 {
			t.Errorf("%s: %v %v", name, resp, err)
		}
	}
	// A pipelined second request is never served.
	conn := c.dial()
	fmt.Fprintf(conn, "POST /v1/messages HTTP/1.1\r\n%sContent-Length: 2\r\n\r\n{}GET /v1/models HTTP/1.1\r\n%s\r\n", auth, auth)
	b, _ := io.ReadAll(conn)
	if n := bytes.Count(b, []byte("HTTP/1.1 ")); n != 1 {
		t.Errorf("%d responses", n)
	}
	if p.hits.Load() != 0 {
		t.Error("reached the provider")
	}
}

func TestPermitted(t *testing.T) {
	for addr, want := range map[string][2]bool{ // public rule, private rule
		"1.1.1.1": {true, true}, "2606:4700::1": {true, true},
		"127.0.0.1": {false, true}, "::1": {false, true}, "10.1.1.1": {false, true}, "192.168.0.1": {false, true},
		"100.64.0.1": {false, true}, "fd12::1": {false, true}, "169.254.1.1": {false, true}, "fe80::1": {false, true},
		"::ffff:10.0.0.1": {false, true}, "::ffff:1.1.1.1": {false, true}, "64:ff9b::101:101": {false, true},
		"169.254.169.254": {}, "169.254.170.2": {}, "::ffff:169.254.169.254": {}, "64:ff9b::a9fe:a9fe": {},
		"64:ff9b:1:a9fe:a9:fe00::": {}, "64:ff9b:1::101:101": {},
		"2002:a9fe:a9fe::1": {}, "fd00:ec2::254": {}, "100.100.100.200": {},
		"0.0.0.0": {}, "::": {}, "224.0.0.1": {}, "ff02::1": {}, "255.255.255.255": {},
	} {
		a := netip.MustParseAddr(addr)
		if got := [2]bool{permitted(a, false), permitted(a, true)}; got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

// Regressions from the independent review

func reserved(t *testing.T, body string) int64 {
	t.Helper()
	r, err := parseRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	_, input, _ := r.reservation(len(body))
	return input
}

func TestReservationCoversEveryByte(t *testing.T) {
	blob := strings.Repeat("Zm9v", 50_000)
	png := "iVBORw0KGgo" + blob
	block := func(b string) string {
		return `{"model":"claude-x","max_tokens":1,"messages":[{"role":"user","content":[` + b + `]}]}`
	}
	for name, tc := range map[string]struct {
		body     string
		min, max int64
	}{
		"text":                 {block(`{"type":"text","text":"` + blob + `"}`), 200_000, 200_200},
		"encrypted tool input": {block(`{"type":"tool_use","input":{"encrypted_x":"` + blob + `"}}`), 200_000, 200_200},
		"image in tool input":  {block(`{"type":"tool_use","input":{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + png + `"}}}`), 200_000, 200_300},
		"signature":            {block(`{"type":"thinking","thinking":"","signature":"` + blob + `"}`), 200_000, 200_200},
		"image":                {block(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + png + `"}}`), maxImageTokens, maxImageTokens + 300},
		"nested image":         {block(`{"type":"tool_result","content":[{"source":{"data":"` + png + `","type":"base64","media_type":"image/png"},"type":"image"}]}`), maxImageTokens, maxImageTokens + 300},
		"not an image":         {block(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + blob + `"}}`), 200_000, 210_000},
		"small PDF":            {block(`{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0x"}}`), contextWindow, contextWindow},
		"compaction":           {message(`,"context_management":{"edits":[{"type":"compact_20260112"}]}`), 2 * 80, 2 * 300},
		"fallback":             {message(`,"fallbacks":[{"model":"claude-y"}]`), 2 * 80, 2 * 300},
	} {
		if got := reserved(t, tc.body); got < tc.min || got > tc.max {
			t.Errorf("%s: reserves %d, want %d to %d", name, got, tc.min, tc.max)
		}
	}
}

func TestReservationUsesDearestModel(t *testing.T) {
	p := newProvider(t, jsonUsage)
	pol := testPolicy()
	pol.Limits.MaxCostUSD = 0.01
	c := start(t, api.GatewayConfig{Upstream: p.URL, Policy: pol, Prices: map[string]api.Price{"claude-x": {Output: 1}, "claude-y": {Output: 1000}}}, testOptions())
	if s := c.post("/v1/messages", message("")).StatusCode; s != 200 {
		t.Fatal(s)
	}
	if s := c.post("/v1/messages", message(`,"fallbacks":[{"model":"claude-y"}]`)).StatusCode; s != 429 {
		t.Fatal(s)
	}
}

// Abandoning a request must cost its whole reservation.
func TestAbortedRequestIsChargedInFull(t *testing.T) {
	body := message("")
	want := int64(len(body) + 100)
	for name, h := range map[string]func(http.ResponseWriter, *http.Request){
		"before headers": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
		"mid-stream": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, strings.Split(stream, "data: {\"type\":\"message_stop")[0])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProvider(t, h)
			c := start(t, api.GatewayConfig{Upstream: p.URL}, testOptions())
			conn := c.dial()
			fmt.Fprintf(conn, "POST /v1/messages HTTP/1.1\r\nHost: g\r\nX-Api-Key: %s\r\nContent-Length: %d\r\n\r\n%s", workerToken, len(body), body)
			for deadline := time.Now().Add(5 * time.Second); p.hits.Load() == 0; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("request did not arrive")
				}
			}
			if name == "mid-stream" {
				conn.Read(make([]byte, 100))
			}
			conn.Close()
			u := c.await("charge", func(m api.Message) bool { return m.Usage != nil && m.Usage.Tokens() > 0 }).Usage
			if u.Tokens() != want {
				t.Fatalf("charged %d, want %d", u.Tokens(), want)
			}
			c.awaitEvent("usage_unavailable", func(map[string]any) bool { return true })
		})
	}
}

func TestUnreachedProviderCostsNothing(t *testing.T) {
	c := start(t, api.GatewayConfig{}, testOptions()) // nothing listens upstream
	if s := c.post("/v1/messages", message("")).StatusCode; s != 502 {
		t.Fatal(s)
	}
	c.awaitEvent("request", field("error_class", "refused"))
	if c.count(func(m api.Message) bool { return m.Usage != nil && m.Usage.Tokens() > 0 }) != 0 {
		t.Fatal("charged")
	}
}

func TestPriceModifiers(t *testing.T) {
	p := newProvider(t, jsonUsage)
	prices := map[string]api.Price{"claude-": {Input: 1, Output: 1}}
	capped := testPolicy()
	capped.Limits.MaxCostUSD = 100
	limited := start(t, api.GatewayConfig{Upstream: p.URL, Policy: capped, Prices: prices}, testOptions())
	free := start(t, api.GatewayConfig{Upstream: p.URL, Prices: prices}, testOptions())
	for extra, want := range map[string]int{
		`,"speed":"fast"`: 403, `,"inference_geo":"us"`: 403, `,"service_tier":"priority"`: 403, `,"speed":1`: 403,
		`,"fallbacks":[{"model":"claude-y","speed":"fast"}]`: 403,
		`,"speed":"standard"`:                                200, `,"speed":null`: 200, `,"inference_geo":"global"`: 200,
		`,"service_tier":"auto"`: 200, `,"service_tier":"standard_only"`: 200,
	} {
		if s := limited.post("/v1/messages", message(extra)).StatusCode; s != want {
			t.Errorf("%s: %d, want %d", extra, s, want)
		}
		if s := free.post("/v1/messages", message(extra)).StatusCode; s != 200 {
			t.Errorf("%s without a cost limit: %d", extra, s)
		}
	}
	fast := strings.Replace(message(""), "claude-x", "claude-x-fast", 1)
	if s := limited.post("/v1/messages", fast).StatusCode; s != 403 {
		t.Errorf("fast variant took the standard price: %d", s)
	}
}

func TestCanaryIsNeverHidden(t *testing.T) {
	pol := testPolicy()
	pol.DLP.Entropy = "detect"
	c := start(t, api.GatewayConfig{Policy: pol}, testOptions())
	var noise strings.Builder
	for i := range 60 {
		fmt.Fprintf(&noise, "%c%s ", 'a'+i%26, mixed)
	}
	body := `{"model":"claude-x","max_tokens":1,"messages":[{"role":"user","content":"` + noise.String() + `agcanary-net-12345"}]}`
	isCanary := func(m api.Message) bool { return m.Event != nil && m.Event.Evidence["canary"] == true }
	for range 3 {
		if got := text(c.post("/v1/messages", body)); strings.Contains(strings.ToLower(got), "canary") {
			t.Fatalf("response names the canary: %s", got)
		}
	}
	c.await("canary event", isCanary)
	c.stdin.Close()
	c.wait()
	if n := c.count(isCanary); n != 3 {
		t.Fatalf("%d canary events for 3 hits", n)
	}
}

func TestProviderHostIsNotEgress(t *testing.T) {
	p := newProvider(t, jsonUsage)
	port := portOf(t, p.Server)
	pol := egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{port, port + 1}, AllowPrivate: true})
	c := start(t, api.GatewayConfig{Upstream: fmt.Sprintf("http://SVC.test:%d", port), Policy: pol}, testOptions())
	c.send(api.Command{Type: api.CmdGrant, Grant: &api.Grant{
		ID: "g1", Expires: time.Now().Add(time.Hour), Operation: api.Operation{Op: api.OpEgress, Target: "svc.test:443"},
	}})
	for _, target := range []string{fmt.Sprintf("svc.test:%d", port), fmt.Sprintf("svc.test.:%d", port+1), "svc.test:443"} {
		if _, _, status := c.connect(target); status != 403 {
			t.Errorf("CONNECT %s: %d", target, status)
		}
	}
	resp, err := c.client(true).Get(fmt.Sprintf("http://svc.test:%d/v1/messages", port))
	if err != nil || resp.StatusCode != 403 {
		t.Errorf("%v %v", resp, err)
	}
	c.awaitEvent("connect", field("reason", "provider_host"))
	if s := c.post("/v1/messages", message("")).StatusCode; s != 200 {
		t.Errorf("relay: %d", s)
	}
}

func TestUnbilledRequestsAreLimited(t *testing.T) {
	p := newProvider(t, jsonUsage)
	pol := testPolicy()
	pol.Limits.NetworkBytes, pol.Limits.NetworkRequests = 0, 0 // the relay does not use the egress budget
	c := start(t, api.GatewayConfig{Upstream: p.URL, Policy: pol}, testOptions())
	for i := range maxUnbilledCalls + 1 {
		want := 200
		if i == maxUnbilledCalls {
			want = 429
		}
		if s := c.post("/v1/messages/count_tokens", message("")).StatusCode; s != want {
			t.Fatalf("call %d: %d", i, s)
		}
	}
	if s := c.post("/v1/messages", message("")).StatusCode; s != 200 {
		t.Fatalf("billed request: %d", s)
	}
	c.awaitEvent("request", func(ev map[string]any) bool {
		return ev["relay_requests"] == float64(maxUnbilledCalls+1) && ev["relay_bytes_out"].(float64) > 1000
	})
	g := &gateway{quota: map[string]*window{}}
	for i, want := range []bool{true, true, true, true, false} {
		if got := g.allowUnbilled(-1); got != want {
			t.Errorf("64 MiB request %d: %v", i, got)
		}
	}
}

func TestOddUpstreamStatusIsReported(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			http.ReadRequest(bufio.NewReader(conn))
			io.WriteString(conn, "HTTP/1.1 099 x\r\nContent-Length: 0\r\n\r\n")
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c := start(t, api.GatewayConfig{
		Upstream: "http://" + ln.Addr().String(),
		Policy:   egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{port}, AllowPrivate: true}),
	}, testOptions())
	resp, err := c.client(true).Get(fmt.Sprintf("http://svc.test:%d/", port))
	if err != nil || resp.StatusCode != 502 {
		t.Fatalf("%v %v", resp, err)
	}
	c.awaitEvent("http", field("status", 99))
	if s := c.post("/v1/messages", message("")).StatusCode; s != 502 {
		t.Fatalf("relay: %d", s)
	}
}

func TestProxyMethodIsRestricted(t *testing.T) {
	c := start(t, api.GatewayConfig{Policy: egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{80}, AllowPrivate: true})}, testOptions())
	for _, method := range []string{githubToken, "TRACE", "get"} {
		conn := c.dial()
		fmt.Fprintf(conn, "%s http://svc.test/ HTTP/1.1\r\nHost: svc.test\r\n\r\n", method)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil || resp.StatusCode != 405 {
			t.Errorf("%v %v", resp, err)
		}
	}
	c.awaitEvent("http", field("reason", "method_not_permitted"))
}

// A connection must be on record before anything reaches the other side, so
// that killing the gateway cannot hide it.
func TestOpenIsReportedBeforeDataFlows(t *testing.T) {
	for name, tc := range map[string]struct {
		open, closing string
		run           func(c *controller, port int)
	}{
		"connect": {"connect_open", "connect", func(c *controller, port int) {
			conn, br, status := c.connect(fmt.Sprintf("svc.test:%d", port))
			if status != 200 {
				c.t.Errorf("status %d", status)
			}
			io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
			io.Copy(io.Discard, br)
		}},
		"http": {"connect_open", "http", func(c *controller, port int) {
			if resp, err := c.client(true).Get(fmt.Sprintf("http://svc.test:%d/", port)); err != nil || resp.StatusCode != 200 {
				c.t.Errorf("%v %v", resp, err)
			}
		}},
		"model": {"request_open", "request", func(c *controller, _ int) {
			if s := c.post("/v1/messages", message("")).StatusCode; s != 200 {
				c.t.Errorf("status %d", s)
			}
		}},
		"count": {"request_open", "request", func(c *controller, _ int) {
			c.post("/v1/messages/count_tokens", message(""))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var dialled atomic.Int64
			p := newProvider(t, jsonUsage)
			port := portOf(t, p.Server)
			opt := testOptions()
			lookup := opt.lookup
			opt.lookup = func(ctx context.Context, h string) ([]netip.Addr, error) {
				dialled.Add(1)
				return lookup(ctx, h)
			}
			c := start(t, api.GatewayConfig{
				Upstream: fmt.Sprintf("http://other.test:%d", port),
				Policy:   egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{port}, AllowPrivate: true}),
			}, opt)
			reached, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			c.mu.Lock()
			c.gate = func(m api.Message) {
				if m.Event != nil && m.Event.Action == tc.open {
					once.Do(func() { close(reached) })
					<-release
				}
			}
			c.mu.Unlock()
			done := make(chan struct{})
			go func() {
				defer close(done)
				tc.run(c, port)
			}()
			<-reached
			time.Sleep(100 * time.Millisecond)
			if dialled.Load() != 0 || p.hits.Load() != 0 {
				t.Error("data moved before the event was written")
			}
			close(release)
			<-done
			open := c.awaitEvent(tc.open, func(map[string]any) bool { return true })
			ev := open.Evidence
			if open.Decision != api.Allow || ev["conn"] == nil || ev["host"] == nil || ev["port"] == nil || ev["rule"] == nil || ev["visibility"] == nil {
				t.Errorf("%+v", open)
			}
			if tc.open == "request_open" && ev["model"] != "claude-x" {
				t.Errorf("model %v", ev["model"])
			}
			c.awaitEvent(tc.closing, field("conn", ev["conn"]))
		})
	}
}

func TestEveryLiveConnectionIsAnnounced(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(endless))
	defer s.Close()
	port := portOf(t, s)
	c := start(t, api.GatewayConfig{Policy: egressPolicy(api.EgressRule{Host: "svc.test", Ports: []int{port}, AllowPrivate: true})}, testOptions())
	for range 5 {
		c.connect(fmt.Sprintf("svc.test:%d", port))
	}
	ids := map[any]bool{}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.messages {
		if m.Event != nil && m.Event.Action == "connect" {
			t.Error("closed early")
		}
		if m.Event != nil && m.Event.Action == "connect_open" {
			ids[m.Event.Evidence["conn"]] = true
		}
	}
	if len(ids) != 5 {
		t.Fatalf("%d of 5 live connections announced", len(ids))
	}
}
