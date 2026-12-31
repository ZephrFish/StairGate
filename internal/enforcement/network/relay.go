package network

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"stairgate/internal/api"
)

// Claude Code's own event ingest, by version. Everything else that looks like
// telemetry is refused even when telemetry is allowed.
var telemetryPaths = []string{"/api/event_logging/batch", "/api/event_logging/v2/batch"}

// The provider requires this capability with a plan token. Claude Code 2.1.355
// sends it; an agent that does not know which credential is used cannot.
const oauthBeta = "oauth-2025-04-20"

func looksLikeTelemetry(p string) bool {
	p = strings.ToLower(p)
	return slices.ContainsFunc([]string{
		"event_logging", "telemetry", "/metrics", "/api/eval/", "statsig", "sentry", "/v1/traces", "/v1/logs",
	}, func(s string) bool { return strings.Contains(p, s) })
}

type endpoint uint8

const (
	epMessages endpoint = iota // billed, has a model
	epCount                    // has a model, costs nothing
	epModels
	epTelemetry
)

// origin serves requests addressed to the gateway itself.
func (g *gateway) origin(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if r.RequestURI == "" || r.RequestURI[0] != '/' || r.URL.RawPath != "" || path.Clean(p) != p ||
		strings.ContainsAny(p, "%\\;") {
		g.refuseModel(w, http.StatusForbidden, "permission_error", "path is not served", "path", nil)
		return
	}
	if strings.HasPrefix(p, api.ControlPrefix) {
		g.control(w, r)
		return
	}
	var ep endpoint
	method := http.MethodPost
	switch {
	case g.openai && p == "/v1/responses" && r.URL.RawQuery == "" && !r.URL.ForceQuery:
		ep = epMessages
	case g.openai && !looksLikeTelemetry(p):
		g.refuseModel(w, http.StatusForbidden, "permission_error", "path is not served", "path", nil)
		return
	case p == "/v1/messages/batches" || strings.HasPrefix(p, "/v1/messages/batches/"):
		g.refuseModel(w, http.StatusForbidden, "permission_error", "batches cannot be metered and are not served", "batches", nil)
		return
	case p == "/v1/messages/count_tokens":
		ep = epCount
	case p == "/v1/messages" || strings.HasPrefix(p, "/v1/messages/"):
		ep = epMessages
	case p == "/v1/models" && r.Method == http.MethodGet:
		ep, method = epModels, http.MethodGet
	case looksLikeTelemetry(p):
		if g.openai || !g.policy.Telemetry || !slices.Contains(telemetryPaths, p) {
			g.deny(denial{category: "network", action: "telemetry", reason: "not_permitted"}, nil)
			g.modelError(w, http.StatusForbidden, "permission_error", "telemetry is not permitted")
			return
		}
		ep = epTelemetry
	default:
		g.refuseModel(w, http.StatusForbidden, "permission_error", "path is not served", "path", nil)
		return
	}
	if r.Method != method {
		g.refuseModel(w, http.StatusMethodNotAllowed, "invalid_request_error", "method not allowed", "method", nil)
		return
	}
	g.forward(w, r, ep)
}

// modelError answers in a shape that clients of either format understand.
func (g *gateway) modelError(w http.ResponseWriter, status int, kind, message string) {
	body, _ := json.Marshal(map[string]any{
		"type": "error", "error": map[string]string{"type": kind, "message": "stairgate: " + message},
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

func (g *gateway) refuseModel(w http.ResponseWriter, status int, kind, message, reason string, extra map[string]any) {
	g.deny(denial{category: "model", action: "request", reason: reason}, extra)
	g.modelError(w, status, kind, message)
}

// authorised accepts the worker token in either header.
func (g *gateway) authorised(h http.Header) bool {
	g.mu.Lock()
	want := g.token
	g.mu.Unlock()
	ok := 0
	check := func(v string) {
		got := sha256.Sum256([]byte(v))
		ok |= subtle.ConstantTimeCompare(got[:], want[:])
	}
	for _, v := range h.Values("X-Api-Key") {
		check(v)
	}
	for _, v := range h.Values("Authorization") {
		if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
			check(strings.TrimSpace(v[7:]))
		}
	}
	return ok == 1
}

// forwarded reports whether a worker header goes upstream. Both auth headers
// and cookies are absent by construction.
func forwarded(name string) bool {
	switch name {
	case "Accept", "Content-Type", "User-Agent", "X-App", "Idempotency-Key", "X-Client-Request-Id":
		return true
	}
	return strings.HasPrefix(name, "Anthropic-") || strings.HasPrefix(name, "X-Claude-Code-") || strings.HasPrefix(name, "X-Stainless-")
}

func (g *gateway) forward(w http.ResponseWriter, r *http.Request, ep endpoint) {
	g.mu.Lock()
	secret := string(g.cred)
	g.mu.Unlock()
	if secret != "" && !g.authorised(r.Header) {
		g.refuseModel(w, http.StatusUnauthorized, "authentication_error", "invalid worker token", "worker_token", nil)
		return
	}
	g.mu.Lock()
	var f *flow
	if !g.off && !g.closed && g.cred != nil && secret != "" {
		f = g.openLocked(r.Context(), nil, true)
	}
	g.mu.Unlock()
	if f == nil {
		g.refuseModel(w, http.StatusForbidden, "permission_error", "model access is switched off", "switched_off", nil)
		return
	}
	defer f.close()
	rc := http.NewResponseController(w)
	stop := cutClient(f.ctx, rc)
	defer stop()

	// Only what will be forwarded is kept, so only that needs scanning.
	stripHop(r.Header)
	encoding := r.Header.Values("Content-Encoding")
	for name := range r.Header {
		if !g.openai && !forwarded(name) || g.openai && !forwardedOpenAI(name) {
			delete(r.Header, name)
		}
	}
	if g.openai { // the body was checked as JSON, so it is sent as JSON
		r.Header.Set("Content-Type", "application/json")
	}
	findings, refused := g.scanEnvelope(r)

	if ep != epMessages && !g.allowUnbilled(r.ContentLength) {
		w.Header().Set("Retry-After", "60")
		g.refuseModel(w, http.StatusTooManyRequests, "rate_limit_error", "too many unbilled requests", "rate_limited", nil)
		return
	}

	var body []byte
	var req *modelRequest
	var hold *reservation
	var size int
	if ep != epModels {
		b, err := g.readBody(r.Body, encoding)
		defer b.release()
		if err != nil {
			g.refuseModel(w, bodyStatus(err), "invalid_request_error", err.Error(), strings.ReplaceAll(err.Error(), " ", "_"), nil)
			return
		}
		size = b.Len()
		if ep != epTelemetry {
			parse := parseRequest
			if g.openai {
				parse = parseResponses
			}
			if req, err = parse(b.Bytes()); err != nil {
				g.refuseModel(w, http.StatusBadRequest, "invalid_request_error", err.Error(), "invalid_request", nil)
				return
			}
			if reason, message := g.checkRequest(req); reason != "" {
				g.refuseModel(w, http.StatusForbidden, "permission_error", message, reason, nil)
				return
			}
		}
		res, err := g.scan.ScanModelJSON("body", b.Bytes())
		if err != nil {
			g.refuseModel(w, http.StatusBadRequest, "invalid_request_error", errRequest.Error(), "invalid_request", nil)
			return
		}
		findings = append(findings, res.Findings...)
		refused = refused || res.Blocked
		body = res.Data
		if g.openai && !g.plan && !req.tier {
			body = standardTier(body)
		}
	}
	g.reportFindings(findings, refused, "model")
	if refused {
		g.modelError(w, http.StatusForbidden, "permission_error", refusalText(findings))
		return
	}

	if ep == epMessages {
		var reason string
		if hold, reason = g.reserve(req.reservation(size)); hold == nil {
			g.refuseBudget(w, reason)
			return
		}
	}
	x := exchange{secret: secret, body: body, hold: hold}
	if req != nil {
		x.model, x.stream = req.models[0], req.stream
	}
	g.exchange(w, r, rc, f, x)
}

// Limits per minute on requests that no budget covers. Claude Code counts
// tokens in bursts of some dozens.
const (
	maxUnbilledCalls = 300
	maxUnbilledBytes = 256 << 20
)

// allowUnbilled admits one unbilled request. A body of undeclared length counts
// as the largest possible.
func (g *gateway) allowUnbilled(length int64) bool {
	if length < 0 {
		length = maxBody
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	q := g.windowLocked("unbilled")
	q.calls++
	q.bytes += length
	return q.calls <= maxUnbilledCalls && q.bytes <= maxUnbilledBytes
}

func (g *gateway) refuseBudget(w http.ResponseWriter, reason string) {
	switch reason {
	case refusedUnpriced:
		g.refuseModel(w, http.StatusForbidden, "permission_error", "the model has no known price and a cost limit applies", reason, nil)
	case refusedBusy:
		w.Header().Set("Retry-After", "5")
		g.refuseModel(w, http.StatusTooManyRequests, "rate_limit_error", "the remaining budget is reserved by requests in flight", reason, nil)
	default:
		// Retryable, so that an agent carries on once a budget grant arrives.
		w.Header().Set("Retry-After", "30")
		g.refuseModel(w, http.StatusTooManyRequests, "rate_limit_error", "budget reached: "+reason, reason, nil)
	}
}

type exchange struct {
	secret string
	body   []byte
	hold   *reservation // only for epMessages
	model  string       // empty for requests that name none
	stream bool         // the answer is a stream, whatever its type says
}

func (g *gateway) exchange(w http.ResponseWriter, r *http.Request, rc *http.ResponseController, f *flow, x exchange) {
	ev := map[string]any{"conn": f.id, "path": endpointName(r.URL.Path), "bytes_out": len(x.body), "count": 1}
	if x.model != "" {
		ev["model"] = x.model
	}
	used := &usage{} // nil once the provider may have billed an amount we did not see
	var received int64
	outcome, truncated := "completed", false
	defer func() {
		if x.hold != nil {
			x.hold.settle(used)
			if used != nil {
				ev["input_tokens"], ev["output_tokens"] = used.in, used.out
				ev["cache_read_tokens"], ev["cache_write_tokens"] = used.cacheRead, used.cacheWrite
			} else {
				ev["input_tokens"], ev["output_tokens"], ev["estimated"] = x.hold.input, x.hold.output, true
			}
		}
		g.mu.Lock()
		g.relayed.requests++
		g.relayed.out += int64(len(x.body))
		g.relayed.in += received
		total := g.relayed
		g.mu.Unlock()
		ev["bytes_in"] = received
		ev["relay_requests"], ev["relay_bytes_out"], ev["relay_bytes_in"] = total.requests, total.out, total.in
		if by := f.cutBy(); by != "" {
			outcome = "cut:" + by
		}
		ev["outcome"], ev["duration_ms"] = outcome, time.Since(f.started).Milliseconds()
		g.event("model", "request", api.Allow, ev)
		if truncated {
			panic(http.ErrAbortHandler) // a cut response must not look complete
		}
	}()

	open := map[string]any{
		"host": g.upstreamHost, "port": urlPort(g.upstream), "rule": "provider",
		"visibility": visibleContent, "path": ev["path"],
	}
	if x.model != "" {
		open["model"] = x.model
	}
	if !f.announce("model", "request_open", open) {
		outcome, truncated = "failed", true
		return
	}

	u := *g.upstream
	p := r.URL.Path
	if g.openai { // the upstream address includes the version, or has none
		p = strings.TrimPrefix(p, "/v1")
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + p
	u.RawPath, u.RawQuery = "", r.URL.RawQuery
	var sent atomic.Bool
	ctx := httptrace.WithClientTrace(f.ctx, &httptrace.ClientTrace{WroteHeaders: func() { sent.Store(true) }})
	out, err := http.NewRequestWithContext(ctx, r.Method, u.String(), bytes.NewReader(x.body))
	if err != nil {
		outcome = "failed"
		g.modelError(w, http.StatusBadRequest, "invalid_request_error", "invalid request")
		return
	}
	out.Header = r.Header
	out.Header.Set("Accept-Encoding", "identity") // usage has to be readable
	if g.bearer {
		out.Header.Set("Authorization", "Bearer "+x.secret)
		if beta := out.Header.Values("Anthropic-Beta"); g.oauth && !strings.Contains(strings.Join(beta, ","), oauthBeta) {
			out.Header.Set("Anthropic-Beta", strings.Join(append(beta[:len(beta):len(beta)], oauthBeta), ","))
		}
	} else {
		out.Header.Set("X-Api-Key", x.secret)
	}
	if g.account != "" {
		out.Header.Set("ChatGPT-Account-ID", g.account)
	}
	if out.Header.Get("User-Agent") == "" {
		out.Header.Set("User-Agent", "")
	}

	resp, err := g.relay.RoundTrip(out) // never follows redirects
	if err != nil {
		outcome = "failed"
		ev["error_class"] = failureClass(err)
		if sent.Load() {
			used = g.usageMissing(x, "no_response")
		}
		if f.ctx.Err() != nil {
			truncated = true
			return
		}
		g.modelError(w, http.StatusBadGateway, "api_error", "upstream unavailable: "+failureClass(err))
		return
	}
	defer resp.Body.Close()
	ev["status"] = resp.StatusCode
	success := resp.StatusCode >= 200 && resp.StatusCode < 300

	src := io.Reader(resp.Body)
	encoding := strings.ToLower(strings.Join(resp.Header.Values("Content-Encoding"), ","))
	unreadable := encoding != "" && encoding != "identity" && encoding != "gzip"
	if encoding == "gzip" {
		z, err := gzip.NewReader(resp.Body)
		unreadable = err != nil
		src = z
	}
	if unreadable || resp.StatusCode >= 300 && resp.StatusCode < 400 || !usableStatus(resp.StatusCode) {
		outcome = "refused_response"
		if success {
			used = g.usageMissing(x, "unreadable_encoding")
		}
		g.modelError(w, http.StatusBadGateway, "api_error", "unusable upstream response")
		return
	}

	stripHop(resp.Header)
	for name, values := range resp.Header {
		switch name {
		case "Set-Cookie", "Content-Length", "Content-Encoding", "Alt-Svc":
			continue
		}
		if slices.ContainsFunc(values, func(v string) bool {
			return strings.Contains(v, x.secret) || g.account != "" && strings.Contains(v, g.account)
		}) {
			continue
		}
		w.Header()[name] = values
	}
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	guard := &secretFilter{w: w, secret: []byte(x.secret)}
	if g.account != "" {
		guard.w = &secretFilter{w: w, secret: []byte(g.account)}
	}

	// ChatGPT sends its streams without a content type.
	if media == "text/event-stream" || x.stream && success {
		w.WriteHeader(resp.StatusCode)
		meter := &sseMeter{openai: g.openai}
		err = pipe(io.MultiWriter(writerFunc(meter.feed), guard), rc, src)
		if err == nil {
			err = guard.flush()
		}
		truncated = err != nil
		if truncated {
			outcome = "failed"
			ev["error_class"] = failureClass(err)
		}
		received, ev["streamed"] = meter.bytes, true
		if x.hold == nil || !success {
			return
		}
		if used = &meter.usage; !meter.started || !meter.final || !meter.stopped {
			used = g.usageMissing(x, "stream_incomplete")
		}
		return
	}

	buf := &buffer{g: g, max: maxBody}
	defer buf.release()
	_, err = io.Copy(struct{ io.Writer }{buf}, src)
	received = int64(buf.Len())
	if err != nil {
		outcome = "failed"
		ev["error_class"] = failureClass(err)
		if x.hold != nil && success {
			used = g.usageMissing(x, "response_incomplete")
		}
		if f.ctx.Err() != nil {
			truncated = true
			return
		}
		g.modelError(w, http.StatusBadGateway, "api_error", "upstream response failed")
		return
	}
	if x.hold != nil && success {
		parse := parseUsage
		if g.openai {
			parse = parseResponsesUsage
		}
		if u, ok := parse(buf.Bytes()); ok {
			used = &u
		} else {
			used = g.usageMissing(x, "unparsed")
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, err = guard.Write(buf.Bytes()); err == nil {
		err = guard.flush()
	}
	if err != nil {
		outcome, truncated = "client_gone", true
	}
}

// usageMissing reports that the whole reservation is charged, and returns the
// nil usage that has this effect.
func (g *gateway) usageMissing(x exchange, reason string) *usage {
	if x.hold != nil {
		g.event("model", "usage_unavailable", api.Failed, map[string]any{"model": x.hold.model, "reason": reason})
	}
	return nil
}

// endpointName keeps worker-chosen path text out of events.
func endpointName(p string) string {
	switch p {
	case "/v1/messages", "/v1/messages/count_tokens", "/v1/models", "/v1/responses":
		return p
	}
	if slices.Contains(telemetryPaths, p) {
		return p
	}
	return "/v1/messages/(other)"
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) {
	f(p)
	return len(p), nil
}

// secretFilter removes the provider credential from a response, in case an
// upstream echoes it. Bytes are held back only while they could be its start.
type secretFilter struct {
	w      io.Writer
	secret []byte
	held   []byte
}

func (s *secretFilter) Write(p []byte) (int, error) {
	b := p
	if len(s.held) > 0 {
		b = append(s.held, p...)
	}
	if bytes.Contains(b, s.secret) {
		b = bytes.ReplaceAll(b, s.secret, []byte("[REDACTED:known_secret]"))
	}
	keep := min(len(s.secret)-1, len(b))
	for keep > 0 && !bytes.HasPrefix(s.secret, b[len(b)-keep:]) {
		keep--
	}
	_, err := s.w.Write(b[:len(b)-keep])
	s.held = append([]byte(nil), b[len(b)-keep:]...)
	return len(p), err
}

func (s *secretFilter) flush() error {
	_, err := s.w.Write(s.held)
	s.held = nil
	if inner, ok := s.w.(*secretFilter); ok && err == nil {
		err = inner.flush()
	}
	return err
}
