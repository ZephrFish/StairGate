package network

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"stairgate/internal/api"
)

const (
	visibleMetadata = "metadata_only" // TLS: only the destination and byte counts are known
	visibleContent  = "content"
)

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.enter() {
		panic(http.ErrAbortHandler)
	}
	defer g.leave()
	switch {
	case r.Method == http.MethodConnect:
		g.connect(w, r)
	case r.URL.Scheme != "" || r.URL.Host != "":
		g.proxy(w, r)
	default:
		g.origin(w, r)
	}
}

// decide applies policy, then grants. A grant is used only where policy says
// no, so that its expiry never cuts something policy allows. by is safe to log.
func (g *gateway) decideLocked(host string, ip netip.Addr, port int) (gr *api.Grant, private bool, by string, ok bool) {
	now := time.Now()
	ok, private, by = api.EgressAllowed(g.policy, nil, now, host, port)
	if ok && ip.IsValid() && !g.listed(host) {
		ok, by = false, "ip-literal"
	}
	if ok {
		return nil, private, by, true
	}
	for i := range g.grants {
		if ok, _, name := api.EgressAllowed(&api.Effective{}, g.grants[i:i+1], now, host, port); ok {
			gr := g.grants[i]
			return &gr, false, name, true
		}
	}
	return nil, false, by, false
}

// listed reports whether every layer names the host itself, not a wildcard.
func (g *gateway) listed(host string) bool {
	for _, layer := range g.policy.Egress {
		hit := false
		for _, r := range layer.Rules {
			hit = hit || r.Host == host
		}
		if !hit {
			return false
		}
	}
	return true
}

type admission struct {
	*flow
	host    string
	port    int
	private bool
	by      string
}

// admit decides on one egress connection and reports a refusal itself.
func (g *gateway) admit(ctx context.Context, action, rawHost, rawPort string) (*admission, int) {
	host, ip, err := canonicalHost(rawHost)
	port, portErr := parsePort(rawPort)
	if err != nil || portErr != nil {
		g.deny(denial{category: "network", action: action, reason: "invalid_destination"}, nil)
		return nil, http.StatusBadRequest
	}
	refuse := func(reason, by string) (*admission, int) {
		// The name itself may carry data, so it is scrubbed like any other text.
		d := denial{category: "network", action: action, target: string(g.scan.Scrub([]byte(host))), port: port, reason: reason}
		ev := map[string]any{"outcome": "denied"}
		if by != "" {
			ev["rule"] = by
		}
		g.deny(d, ev)
		return nil, http.StatusForbidden
	}
	if res := g.scan.Scan("host", []byte(rawHost)); needsRefusal(res) {
		g.reportFindings(res.Findings, true, "host")
		return nil, http.StatusForbidden
	}

	g.mu.Lock()
	a := &admission{host: host, port: port}
	limits, reason := &g.policy.Limits, ""
	gr, private, by, ok := g.decideLocked(host, ip, port)
	switch {
	case g.off || g.closed:
		reason, by = "network_off", ""
	case host == g.upstreamHost:
		// A tunnel to the provider would skip every check on model requests.
		reason, by = "provider_host", ""
	case !ok:
		reason = "not_permitted"
	case g.usage.NetworkRequests >= limits.NetworkRequests:
		g.holdLocked(holdRequests)
		reason, by = holdRequests, ""
	case g.held[holdBytes] || g.usage.BytesIn+g.usage.BytesOut >= limits.NetworkBytes:
		g.holdLocked(holdBytes)
		reason, by = holdBytes, ""
	default:
		g.usage.NetworkRequests++
		a.private, a.by = private, by
		a.flow = g.openLocked(ctx, gr, false)
	}
	g.mu.Unlock()
	if reason != "" {
		return refuse(reason, by)
	}
	visibility := visibleContent
	if action == "connect" {
		visibility = visibleMetadata
	}
	if !a.announce("network", "connect_open", map[string]any{
		"host": host, "port": port, "rule": a.by, "visibility": visibility, "via": action,
	}) {
		a.report(action, visibility, "failed", nil, nil)
		a.close()
		return nil, http.StatusServiceUnavailable
	}
	return a, 0
}

// report emits the closing event of an admitted connection.
func (a *admission) report(action, visibility, outcome string, err error, extra map[string]any) {
	d := api.Allow
	ev := map[string]any{
		"conn": a.id, "host": a.host, "port": a.port, "rule": a.by, "visibility": visibility, "count": 1,
		"bytes_out": a.out.Load(), "bytes_in": a.in.Load(),
		"duration_ms": time.Since(a.started).Milliseconds(),
	}
	if by := a.cutBy(); by != "" {
		outcome = "cut:" + by
	} else if err != nil {
		class := failureClass(err)
		ev["error_class"] = class
		if class == "denied" {
			d, outcome = api.Deny, "denied"
			a.g.mu.Lock()
			a.g.usage.Denied++
			a.g.mu.Unlock()
		}
	}
	ev["outcome"] = outcome
	maps.Copy(ev, extra)
	a.g.event("network", action, d, ev)
}

func refuse(w http.ResponseWriter, status int, text string) {
	w.Header().Set("X-Stairgate", "refused")
	http.Error(w, "stairgate: "+text, status)
}

func failureStatus(err error) int {
	switch failureClass(err) {
	case "denied":
		return http.StatusForbidden
	case "timeout":
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

func (g *gateway) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.URL.Host)
	if err != nil || r.URL.Path != "" {
		refuse(w, http.StatusBadRequest, "CONNECT needs host:port")
		return
	}
	a, status := g.admit(r.Context(), "connect", host, port)
	if a == nil {
		refuse(w, status, "destination refused")
		return
	}
	defer a.close()
	up, err := g.dial(a.ctx, a.host, a.port, a.private)
	if err != nil {
		a.report("connect", visibleMetadata, "failed", err, nil)
		refuse(w, failureStatus(err), "connection failed: "+failureClass(err))
		return
	}
	defer up.Close()
	client, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		a.report("connect", visibleMetadata, "failed", err, nil)
		return
	}
	defer client.Close()
	client.SetDeadline(time.Time{})
	stop := context.AfterFunc(a.ctx, func() {
		up.Close()
		client.Close()
	})
	defer stop()

	outcome := "client_gone"
	if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
		// rw.Reader cancels the request context at EOF, which would turn a
		// client's half-close into a cut. Take only what it has buffered.
		early, _ := rw.Reader.Peek(rw.Reader.Buffered())
		outcome, err = tunnel(client, io.MultiReader(bytes.NewReader(early), client), up, a.flow)
	}
	a.report("connect", visibleMetadata, outcome, err, nil)
}

// tunnel copies until the upstream finishes. A client may close its sending
// side first and still receive the rest.
func tunnel(client net.Conn, fromClient io.Reader, up net.Conn, f *flow) (string, error) {
	metered := &meteredConn{up, f}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		if _, err := io.Copy(metered, struct{ io.Reader }{fromClient}); err != nil {
			up.Close()
		} else if c, ok := up.(*net.TCPConn); ok {
			c.CloseWrite()
		}
	}()
	_, err := io.Copy(struct{ io.Writer }{client}, struct{ io.Reader }{metered})
	client.Close()
	up.Close()
	<-sent
	if errors.Is(err, net.ErrClosed) || errors.Is(err, errBudget) || f.ctx.Err() != nil {
		err = nil
	}
	if err != nil {
		return "failed", err
	}
	return "closed", nil
}

func urlPort(u *url.URL) int {
	if u.Port() == "" {
		if u.Scheme == "http" {
			return 80
		}
		return 443
	}
	n, _ := parsePort(u.Port())
	return n
}

var proxyMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// proxy serves absolute-form http:// requests, whose content is visible.
func (g *gateway) proxy(w http.ResponseWriter, r *http.Request) {
	if r.URL.Scheme != "http" || r.URL.Opaque != "" || r.URL.Hostname() == "" {
		refuse(w, http.StatusBadRequest, "only http:// may be proxied; use CONNECT for TLS")
		return
	}
	if !slices.Contains(proxyMethods, r.Method) { // any token parses as a method
		g.deny(denial{category: "network", action: "http", reason: "method_not_permitted"}, nil)
		refuse(w, http.StatusMethodNotAllowed, "method not permitted")
		return
	}
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	a, status := g.admit(r.Context(), "http", r.URL.Hostname(), port)
	if a == nil {
		refuse(w, status, "destination refused")
		return
	}
	defer a.close()
	// Deferred, so that no way out of this function skips the event.
	outcome, detail := "failed", map[string]any{"method": r.Method}
	var err error
	defer func() { a.report("http", visibleContent, outcome, err, detail) }()
	rc := http.NewResponseController(w)
	stop := cutClient(a.ctx, rc)
	defer stop()

	stripHop(r.Header)
	envelope, refused := g.scanEnvelope(r)
	body, bodyErr := g.readBody(r.Body, r.Header.Values("Content-Encoding"))
	defer body.release()
	if bodyErr != nil {
		outcome, detail["reason"] = "refused", bodyErr.Error()
		refuse(w, bodyStatus(bodyErr), bodyErr.Error())
		return
	}
	res, bodyRefused := g.scanBody(body.Bytes())
	findings := append(envelope, res.Findings...)
	refused = refused || bodyRefused
	g.reportFindings(findings, refused, a.host)
	if refused {
		outcome, detail["reason"] = "refused", "dlp"
		refuse(w, http.StatusForbidden, refusalText(findings))
		return
	}

	u := *r.URL
	u.User = nil
	out, reqErr := http.NewRequestWithContext(a.ctx, r.Method, u.String(), bytes.NewReader(res.Data))
	if reqErr != nil {
		outcome, detail["reason"] = "refused", "invalid_request"
		refuse(w, http.StatusBadRequest, "invalid request")
		return
	}
	out.Header = r.Header
	out.Header.Del("Content-Encoding") // decoded above
	out.Header.Del("Content-Length")
	if out.Header.Get("User-Agent") == "" {
		out.Header.Set("User-Agent", "") // keeps net/http from adding its own
	}
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 5 * time.Minute,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := g.dial(ctx, a.host, a.port, a.private)
			if err != nil {
				return nil, err
			}
			return &meteredConn{c, a.flow}, nil
		},
	}
	var resp *http.Response
	resp, err = tr.RoundTrip(out) // never follows redirects
	if err != nil {
		refuse(w, failureStatus(err), "request failed: "+failureClass(err))
		return
	}
	defer resp.Body.Close()
	detail["status"] = resp.StatusCode
	if !usableStatus(resp.StatusCode) {
		refuse(w, http.StatusBadGateway, "invalid upstream status")
		return
	}
	stripHop(resp.Header)
	maps.Copy(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if err = pipe(w, rc, resp.Body); err != nil {
		panic(http.ErrAbortHandler) // the client must not take a cut response for a whole one
	}
	outcome = "closed"
}

// usableStatus excludes codes that net/http parses but refuses to write, and
// interim ones, which are never a final answer.
func usableStatus(code int) bool { return code >= 200 && code <= 599 }

// cutClient unblocks reads from and writes to the client once ctx is cut.
func cutClient(ctx context.Context, rc *http.ResponseController) (stop func() bool) {
	return context.AfterFunc(ctx, func() {
		past := time.Unix(1, 0)
		rc.SetReadDeadline(past)
		rc.SetWriteDeadline(past)
	})
}

// pipe copies a response, flushing every chunk.
func pipe(w io.Writer, rc *http.ResponseController, src io.Reader) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if ferr := rc.Flush(); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
