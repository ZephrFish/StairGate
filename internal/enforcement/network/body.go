package network

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"

	"stairgate/internal/api"
	"stairgate/internal/enforcement/dlp"
)

var (
	errEncoding = errors.New("unsupported content encoding")
	errTooLarge = errors.New("body too large")
	errBusy     = errors.New("too much data in flight")
	errBody     = errors.New("unreadable body")
)

// buffer is a request or response held in memory and charged to the
// gateway-wide allowance until released.
type buffer struct {
	g   *gateway
	max int
	bytes.Buffer
	charged int64
}

func (b *buffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, errTooLarge
	}
	b.charged += int64(len(p))
	if b.g.buffered.Add(int64(len(p))) > maxBuffered {
		return 0, errBusy
	}
	return b.Buffer.Write(p)
}

func (b *buffer) release() {
	b.g.buffered.Add(-b.charged)
	b.charged = 0
}

// readBody reads and decodes a whole body. The limit applies after decoding.
func (g *gateway) readBody(body io.Reader, encoding []string) (*buffer, error) {
	b := &buffer{g: g, max: maxBody}
	src := body
	switch enc := strings.ToLower(strings.Join(encoding, ",")); enc {
	case "", "identity":
	case "gzip":
		z, err := gzip.NewReader(body)
		if err != nil {
			return b, errBody
		}
		src = z
	default:
		return b, errEncoding
	}
	// Hides ReadFrom, which would bypass the accounting in Write.
	if _, err := io.Copy(struct{ io.Writer }{b}, src); err != nil {
		if err != errTooLarge && err != errBusy {
			err = errBody
		}
		return b, err
	}
	return b, nil
}

func bodyStatus(err error) int {
	switch err {
	case errEncoding:
		return http.StatusUnsupportedMediaType
	case errTooLarge:
		return http.StatusRequestEntityTooLarge
	case errBusy:
		return http.StatusServiceUnavailable
	}
	return http.StatusBadRequest
}

// scanEnvelope scans the request line and headers. They cannot be redacted
// without changing the request's meaning, so anything beyond detect refuses it.
func (g *gateway) scanEnvelope(r *http.Request) (findings []api.Finding, refused bool) {
	var b bytes.Buffer
	b.WriteString(r.RequestURI)
	if plain, err := url.QueryUnescape(r.RequestURI); err == nil && plain != r.RequestURI {
		b.WriteByte('\n')
		b.WriteString(plain)
	}
	res := g.scan.Scan("url", b.Bytes())
	findings, refused = res.Findings, needsRefusal(res)

	b.Reset()
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for _, v := range r.Header[name] {
			b.WriteString(name + "\n" + v + "\n")
		}
	}
	res = g.scan.Scan("headers", b.Bytes())
	return append(findings, res.Findings...), refused || needsRefusal(res)
}

func needsRefusal(r dlp.Result) bool {
	return r.Blocked || slices.ContainsFunc(r.Findings, func(f api.Finding) bool { return f.Action == "redact" })
}

// scanBody handles bodies of any type sent to an egress destination.
func (g *gateway) scanBody(data []byte) (res dlp.Result, refused bool) {
	if t := bytes.TrimLeft(data, " \t\r\n"); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		if j, err := g.scan.ScanJSON("body", data); err == nil {
			return j, j.Blocked
		}
	}
	res = g.scan.Scan("body", data)
	refused = res.Blocked
	if bytes.IndexByte(data, '%') >= 0 || bytes.IndexByte(data, '+') >= 0 {
		// Form encoding can hide a value we then have no safe way to rewrite.
		if plain, err := url.QueryUnescape(string(res.Data)); err == nil {
			if d := g.scan.Scan("body", []byte(plain)); needsRefusal(d) {
				res.Findings = append(res.Findings, d.Findings...)
				refused = true
			}
		}
	}
	return res, refused
}

const maxReported = 50

// categories lists what was found, each once.
func categories(fs []api.Finding) string {
	var names []string
	for _, f := range fs {
		if !slices.Contains(names, f.Category) {
			names = append(names, f.Category)
		}
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

func hasCanary(fs []api.Finding) bool {
	return slices.ContainsFunc(fs, func(f api.Finding) bool { return f.Category == "canary" })
}

// refusalText tells the agent why its request was refused. It never says that
// a canary was hit, which would tell an attacker which value is the decoy.
func refusalText(fs []api.Finding) string {
	named := categories(slices.DeleteFunc(slices.Clone(fs), func(f api.Finding) bool {
		return f.Category == "canary" || f.Action == "detect"
	}))
	if named == "" {
		named = "sensitive data"
	}
	return "request contains " + named
}

// reportFindings emits the event for one scanned request.
func (g *gateway) reportFindings(fs []api.Finding, refused bool, target string) {
	if len(fs) == 0 {
		return
	}
	ev := map[string]any{"findings": fs[:min(len(fs), maxReported)], "total": len(fs)}
	canary := hasCanary(fs)
	if canary {
		ev["canary"] = true // computed over every finding, not only those listed
	}
	if refused && canary {
		// The controller ends the session on this, so it is never aggregated.
		g.mu.Lock()
		g.usage.Denied++
		g.mu.Unlock()
		ev["target"], ev["reason"], ev["count"] = target, categories(fs), 1
		g.event("dlp", "outbound", api.Deny, ev)
		return
	}
	if refused {
		g.deny(denial{category: "dlp", action: "outbound", target: target, reason: categories(fs)}, ev)
		return
	}
	d := api.Observe
	if slices.ContainsFunc(fs, func(f api.Finding) bool { return f.Action == "redact" }) {
		d = api.Redact
	}
	ev["target"] = target
	g.event("dlp", "outbound", d, ev)
}

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Http2-Settings", "Expect",
}

// stripHop removes headers that concern a single connection.
func stripHop(h http.Header) {
	for _, v := range h["Connection"] {
		for name := range strings.SplitSeq(v, ",") {
			h.Del(textproto.TrimString(name))
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}
