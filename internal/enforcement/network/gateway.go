// Package network is the gateway: the worker's only way out. It relays model
// requests with the real credential, proxies permitted egress, enforces
// budgets and scans what it can see. It holds no state on disk and refuses
// everything once it loses its controller.
package network

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/enforcement/dlp"
)

const (
	maxCommand  = 16 << 20
	maxBody     = 64 << 20  // decoded, one request
	maxBuffered = 256 << 20 // decoded, all requests in flight
	maxConns    = 1024
	outboxSize  = 4096
)

var (
	errControllerLost = errors.New("controller lost: end of input")
	errHeartbeat      = errors.New("controller lost: no heartbeat")
	errMalformed      = errors.New("malformed command")
	errStalled        = errors.New("controller is not reading messages")
	errOutput         = errors.New("cannot write to the controller")
	errListen         = errors.New("cannot listen on the gateway socket")
	errServer         = errors.New("gateway server failed")
)

type options struct {
	heartbeat time.Duration // silence that counts as a lost controller
	stall     time.Duration // longest single write to the controller
	answer    time.Duration // longest wait for a control API answer
	window    time.Duration // identical denials within it are aggregated
	lookup    func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Serve runs the gateway until ctx ends or the controller is lost, and always
// returns an error. Every connection is closed by the time it returns.
func Serve(ctx context.Context, in io.Reader, out io.Writer, socket string) error {
	return serve(ctx, in, out, socket, options{
		heartbeat: api.HeartbeatTimeout,
		stall:     api.HeartbeatTimeout,
		answer:    10 * time.Second,
		window:    10 * time.Second,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	})
}

func serve(ctx context.Context, in io.Reader, out io.Writer, socket string, opt options) (err error) {
	failed := make(chan error, 1)
	fail := func(err error) {
		select {
		case failed <- err:
		default: // the first failure is the one reported
		}
	}
	box := newOutbox(out, fail)
	var g *gateway
	defer func() {
		if g != nil {
			g.shutdown()
		}
		box.post(api.Message{Type: api.MsgFatal, Error: err.Error()})
		box.close(2 * time.Second)
	}()

	stop := make(chan struct{})
	defer close(stop)
	commands := readCommands(in, stop)
	deadline := time.NewTimer(opt.heartbeat)
	defer deadline.Stop()

	select {
	case c := <-commands:
		if c.err != nil {
			return c.err
		}
		if c.Type != api.CmdConfig || c.Config == nil {
			return errMalformed
		}
		if g, err = newGateway(c.Config, box, opt); err != nil {
			return err
		}
	case <-deadline.C:
		return errHeartbeat
	case <-ctx.Done():
		return ctx.Err()
	}

	ln, err := listen(socket)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:                      g,
		ReadHeaderTimeout:            time.Minute,
		MaxHeaderBytes:               maxHeader,
		ErrorLog:                     log.New(io.Discard, "", 0),
		DisableGeneralOptionsHandler: true,
	}
	// One request per connection: checkedConn vets exactly one header block.
	srv.SetKeepAlivesEnabled(false)
	defer srv.Close()
	go func() {
		srv.Serve(&checkedListener{Listener: ln, g: g})
		fail(errServer)
	}()
	box.post(api.Message{Type: api.MsgReady})

	deadline.Reset(opt.heartbeat)
	tick := time.NewTicker(min(time.Second, opt.stall/4))
	defer tick.Stop()
	lastFlush := time.Now()
	for {
		select {
		case c := <-commands:
			if c.err != nil {
				return c.err
			}
			if c.Type == api.CmdHeartbeat {
				deadline.Reset(opt.heartbeat)
			}
			if err := g.command(c.Command); err != nil {
				return err
			}
		case <-deadline.C:
			return errHeartbeat
		case err := <-failed:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case now := <-tick.C:
			if box.blockedFor(now) > opt.stall {
				return errStalled
			}
			g.postUsage()
			if now.Sub(lastFlush) >= opt.window {
				g.flushDenials()
				lastFlush = now
			}
		}
	}
}

func listen(socket string) (net.Listener, error) {
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errListen
		}
		os.Remove(socket) // left by an earlier gateway on the same volume
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return nil, errListen
	}
	if err := os.Chmod(socket, 0o666); err != nil {
		ln.Close()
		return nil, errListen
	}
	return ln, nil
}

type command struct {
	api.Command
	err error
}

func readCommands(in io.Reader, stop <-chan struct{}) <-chan command {
	ch := make(chan command)
	go func() {
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 0, 64<<10), maxCommand)
		send := func(c command) bool {
			select {
			case ch <- c:
				return c.err == nil
			case <-stop:
				return false
			}
		}
		for sc.Scan() {
			var c command
			dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
			dec.DisallowUnknownFields()
			if dec.Decode(&c.Command) != nil || dec.More() {
				c = command{err: errMalformed}
			}
			clear(sc.Bytes()) // the first line holds the credential
			if !send(c) {
				return
			}
		}
		if errors.Is(sc.Err(), bufio.ErrTooLong) {
			send(command{err: errMalformed})
			return
		}
		send(command{err: errControllerLost})
	}()
	return ch
}

// outbox is the only writer to the controller. post never blocks; a full
// queue ends the gateway, so nothing is dropped while traffic still flows.
type letter struct {
	api.Message
	written chan struct{} // closed once stdout has the line; may be nil
}

type outbox struct {
	w     io.Writer
	fail  func(error)
	ch    chan letter
	quit  chan struct{}
	done  chan struct{}
	since atomic.Int64 // start of the write in progress, 0 when idle
}

func newOutbox(w io.Writer, fail func(error)) *outbox {
	b := &outbox{w: w, fail: fail, ch: make(chan letter, outboxSize), quit: make(chan struct{}), done: make(chan struct{})}
	go b.run()
	return b
}

func (b *outbox) post(m api.Message) { b.send(letter{Message: m}) }

func (b *outbox) send(l letter) {
	select {
	case b.ch <- l:
	default:
		b.fail(errStalled)
	}
}

// deliver posts m and reports whether it was written before ctx ended.
func (b *outbox) deliver(ctx context.Context, m api.Message) bool {
	written := make(chan struct{})
	b.send(letter{m, written})
	select {
	case <-written:
		return true
	case <-ctx.Done():
	case <-b.done:
	}
	return false
}

func (b *outbox) run() {
	defer close(b.done)
	for {
		select {
		case m := <-b.ch:
			if !b.write(m) {
				return
			}
		case <-b.quit:
			for {
				select {
				case m := <-b.ch:
					if !b.write(m) {
						return
					}
				default:
					return
				}
			}
		}
	}
}

func (b *outbox) write(l letter) bool {
	line, err := json.Marshal(l.Message)
	if err == nil {
		b.since.Store(time.Now().UnixNano())
		_, err = b.w.Write(append(line, '\n'))
		b.since.Store(0)
	}
	if err != nil {
		b.fail(errOutput)
		return false
	}
	if l.written != nil {
		close(l.written)
	}
	return true
}

func (b *outbox) blockedFor(now time.Time) time.Duration {
	if s := b.since.Load(); s != 0 {
		return now.Sub(time.Unix(0, s))
	}
	return 0
}

func (b *outbox) close(wait time.Duration) {
	close(b.quit)
	select {
	case <-b.done:
	case <-time.After(wait):
	}
}

type budget struct {
	tokens int64
	cost   float64
}

type volume struct{ requests, out, in int64 }

type gateway struct {
	opt          options
	box          *outbox
	policy       *api.Effective
	scan         *dlp.Scanner
	lab          bool
	upstream     *url.URL
	upstreamHost string // canonical
	bearer       bool
	oauth        bool // the credential is a Claude plan token
	openai       bool // the worker and the provider speak the OpenAI Responses format
	plan         bool // the credential is a ChatGPT plan token
	account      string
	prices       map[string]api.Price
	relay        *http.Transport
	buffered     atomic.Int64

	mu       sync.Mutex
	closed   bool
	off      bool
	cred     []byte   // nil once revoked
	token    [32]byte // SHA-256 of the worker token
	grants   []api.Grant
	budgets  map[string]budget // applied budget grants by ID
	extra    budget            // their sum
	usage    api.Usage
	posted   api.Usage
	reserved budget
	held     map[string]bool
	flows    map[*flow]struct{}
	denials  map[denial]int64
	pending  map[string]chan api.Command
	quota    map[string]*window
	relayed  volume // model relay traffic, apart from the egress budget
	released bool
	beat     chan struct{} // closed and replaced on every release or heartbeat
	active   int
	idle     chan struct{} // closed when active reaches 0 after closed
}

func newGateway(c *api.GatewayConfig, box *outbox, opt options) (*gateway, error) {
	if c.Policy == nil {
		return nil, errors.New("config: no policy")
	}
	g := &gateway{
		opt: opt, box: box, policy: c.Policy, lab: c.Laboratory, prices: c.Prices,
		bearer:  c.AuthScheme == "bearer" || c.AuthScheme == "oauth" || c.AuthScheme == "chatgpt",
		oauth:   c.AuthScheme == "oauth",
		openai:  c.API == api.APIOpenAI,
		plan:    c.AuthScheme == "chatgpt",
		account: c.Account,
		cred:    []byte(c.Credential),
		token:   sha256.Sum256([]byte(c.WorkerToken)),
		usage:   api.Usage{CostKnown: true},
		budgets: map[string]budget{},
		held:    map[string]bool{},
		flows:   map[*flow]struct{}{},
		denials: map[denial]int64{},
		pending: map[string]chan api.Command{},
		quota:   map[string]*window{},
		beat:    make(chan struct{}),
		idle:    make(chan struct{}),
	}
	g.posted = g.usage
	if !g.bearer && c.AuthScheme != "x-api-key" || g.openai && c.AuthScheme != "bearer" && !g.plan || !g.openai && g.plan {
		return nil, errors.New("config: unknown auth scheme")
	}
	if !g.openai && c.API != "" {
		return nil, errors.New("config: unknown model API")
	}
	if c.WorkerToken == "" {
		return nil, errors.New("config: no worker token")
	}
	u, err := url.Parse(c.Upstream)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Scheme != "https" && !(u.Scheme == "http" && c.Laboratory) {
		return nil, errors.New("config: invalid upstream")
	}
	g.upstream = u
	if g.upstreamHost, _, err = canonicalHost(u.Hostname()); err != nil {
		return nil, errors.New("config: invalid upstream")
	}
	// The real credential should never reach the worker. If it does, it must not leave again.
	if g.scan, err = dlp.New(c.Policy.DLP, append([]string{c.Credential}, c.Exact...)); err != nil {
		return nil, err
	}
	g.relay = &http.Transport{
		DialContext:           g.dialUpstream,
		DisableCompression:    true, // we ask for identity ourselves
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 15 * time.Minute, // non-streaming completions are slow
		IdleConnTimeout:       time.Minute,
		MaxIdleConnsPerHost:   16,
	}
	return g, nil
}

func (g *gateway) command(c api.Command) error {
	switch c.Type {
	case api.CmdHeartbeat, api.CmdRelease:
		g.mu.Lock()
		g.released = g.released || c.Type == api.CmdRelease
		close(g.beat)
		g.beat = make(chan struct{})
		g.mu.Unlock()
	case api.CmdNetworkOff:
		g.mu.Lock()
		g.off = true
		g.cut(errNetworkOff, func(*flow) bool { return true })
		g.mu.Unlock()
		g.relay.CloseIdleConnections()
	case api.CmdNetworkOn:
		g.mu.Lock()
		g.off = false
		g.mu.Unlock()
	case api.CmdGrant:
		if c.Grant == nil || c.Grant.ID == "" {
			return errMalformed
		}
		return g.grant(*c.Grant)
	case api.CmdRevokeGrant:
		if c.ID == "" {
			return errMalformed
		}
		g.revoke(c.ID)
	case api.CmdAnswer:
		g.mu.Lock()
		if ch, ok := g.pending[c.ID]; ok { // otherwise the caller has given up
			delete(g.pending, c.ID)
			ch <- c
		}
		g.mu.Unlock()
	case api.CmdRevokeCreds:
		g.mu.Lock()
		clear(g.cred)
		g.cred, g.token = nil, [32]byte{}
		g.cut(errRevoked, func(f *flow) bool { return f.model })
		g.mu.Unlock()
		g.relay.CloseIdleConnections()
	default:
		return errMalformed
	}
	return nil
}

func (g *gateway) shutdown() {
	g.mu.Lock()
	g.closed = true
	g.cut(errClosing, func(*flow) bool { return true })
	if g.active == 0 {
		close(g.idle)
	}
	clear(g.cred)
	g.cred = nil
	close(g.beat) // wakes init streams, which then see closed
	g.beat = nil
	g.mu.Unlock()
	select { // let connections report how they ended
	case <-g.idle:
	case <-time.After(time.Second):
	}
	g.relay.CloseIdleConnections()
	g.flushDenials()
	g.postUsage()
}

func (g *gateway) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		g.active++
	}
	return !g.closed
}

func (g *gateway) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active--; g.active == 0 && g.closed {
		close(g.idle)
	}
}

// Causes for cutting a live connection. The text is the outcome in events.
var (
	errNetworkOff = errors.New("network_off")
	errRevoked    = errors.New("revoked")
	errExpired    = errors.New("grant_expired")
	errBudget     = errors.New("budget_reached")
	errClosing    = errors.New("gateway_closing")
)

// flow is one admitted exchange with the outside. Ending its context cuts it.
type flow struct {
	id      string // "conn" in its opening and closing events
	g       *gateway
	ctx     context.Context
	cancel  context.CancelCauseFunc
	stop    context.CancelFunc // expiry timer
	grant   string
	model   bool
	started time.Time
	out, in atomic.Int64
}

// openLocked registers a flow. The caller holds g.mu and has checked off and closed.
func (g *gateway) openLocked(ctx context.Context, gr *api.Grant, model bool) *flow {
	f := &flow{id: api.NewID("conn_"), g: g, model: model, started: time.Now(), stop: func() {}}
	if gr != nil {
		f.grant = gr.ID
		ctx, f.stop = context.WithDeadlineCause(ctx, gr.Expires, errExpired)
	}
	f.ctx, f.cancel = context.WithCancelCause(ctx)
	g.flows[f] = struct{}{}
	return f
}

func (f *flow) close() {
	f.g.mu.Lock()
	delete(f.g.flows, f)
	f.g.mu.Unlock()
	f.cancel(nil)
	f.stop()
}

// cutBy names the control that ended the flow, or "".
func (f *flow) cutBy() string {
	cause := context.Cause(f.ctx)
	for _, e := range []error{errNetworkOff, errRevoked, errExpired, errBudget, errClosing} {
		if errors.Is(cause, e) {
			return e.Error()
		}
	}
	return ""
}

func (g *gateway) cut(cause error, match func(*flow) bool) {
	for f := range g.flows {
		if match(f) {
			f.cancel(cause)
		}
	}
}

func eventMessage(category, action string, d api.Decision, evidence map[string]any) api.Message {
	return api.Message{Type: api.MsgEvent, Event: &api.Event{
		Time: time.Now().UTC(), Source: api.SourceGateway,
		Category: category, Action: action, Decision: d, Evidence: evidence,
	}}
}

func (g *gateway) event(category, action string, d api.Decision, evidence map[string]any) {
	g.box.post(eventMessage(category, action, d, evidence))
}

// announce reports an admitted flow and returns once stdout has the event, so
// that killing the gateway mid-connection still leaves a trace. Nothing may go
// upstream before it, and nothing may go at all if it returns false. Events are
// not aggregated: the request budget, the token budget and the limit on
// unbilled requests already bound how many flows there can be.
func (f *flow) announce(category, action string, evidence map[string]any) bool {
	evidence["conn"], evidence["outcome"] = f.id, "open"
	return f.g.box.deliver(f.ctx, eventMessage(category, action, api.Allow, evidence)) && f.ctx.Err() == nil
}

// denial identifies refusals that are the same for reporting purposes.
type denial struct {
	category, action, target, reason string
	port                             int
}

func (d denial) evidence(count int64) map[string]any {
	ev := map[string]any{"reason": d.reason, "count": count}
	if d.target != "" {
		ev["target"] = d.target
	}
	if d.port != 0 {
		ev["host"], ev["port"] = d.target, d.port
		delete(ev, "target")
	}
	return ev
}

const maxDenialKeys = 512

// deny reports the first refusal of a kind at once and counts repeats, which
// flushDenials reports. The counts in events always add up to the total.
func (g *gateway) deny(d denial, extra map[string]any) {
	g.mu.Lock()
	g.usage.Denied++
	n, seen := g.denials[d]
	if !seen && len(g.denials) >= maxDenialKeys {
		d = denial{category: d.category, action: d.action, target: "(various)", reason: "various"}
		n, seen = g.denials[d]
	}
	if seen {
		g.denials[d] = n + 1
		g.mu.Unlock()
		return
	}
	g.denials[d] = 0
	g.mu.Unlock()
	ev := d.evidence(1)
	for k, v := range extra {
		ev[k] = v
	}
	g.event(d.category, d.action, api.Deny, ev)
}

func (g *gateway) flushDenials() {
	g.mu.Lock()
	repeats := g.denials
	g.denials = map[denial]int64{}
	g.mu.Unlock()
	for d, n := range repeats {
		if n > 0 {
			ev := d.evidence(n)
			ev["repeated"] = true
			g.event(d.category, d.action, api.Deny, ev)
		}
	}
}
