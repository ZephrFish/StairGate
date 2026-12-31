package network

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"stairgate/internal/api"
)

var (
	errRequest   = errors.New("request body is not valid JSON")
	errDuplicate = errors.New("request body has a duplicate member name")
	errModel     = errors.New("request body needs a model")
	errModelName = errors.New("a model name is malformed")
	errMaxTokens = errors.New("max_tokens is not a usable integer")
)

const (
	// defaultMaxTokens is reserved when a request omits max_tokens. The provider
	// requires the field, so this only bounds a request it is about to refuse.
	defaultMaxTokens = 4096

	// No text costs more than one token per byte. These cover what is not text.
	maxImageTokens = 4784      // the provider scales larger images down to this
	contextWindow  = 1_050_000 // no model accepts more input; also the cost of a document we cannot measure
	toolsOverhead  = 1000      // system prompt added when any tool is declared
	schemaOverhead = 7000      // largest provider-defined tool schema, named by type only
)

// modelName allows what model IDs consist of. Claude Code's "[1m]" suffix is
// client-side: 2.1.355 removes it before sending.
var modelName = regexp.MustCompile(`^[A-Za-z0-9._:@/-]{1,128}$`)

// modelRequest is what the gateway needs to know about a request. Duplicate
// names are refused at every depth: a provider that keeps a different
// duplicate than we do would act on a request we never checked.
type modelRequest struct {
	models    []string // the main one first
	maxTokens int64
	urls      []string // fetched by the provider, so they are egress

	serverTool bool // a tool the provider runs, other than tool search
	remote     bool // content or tools held or fetched elsewhere that we cannot see
	anyModel   bool // lets the provider choose the model
	modifier   bool // changes the price
	unknown    bool // something nobody checked; OpenAI format only
	tier       bool // names a service tier; OpenAI format only
	stream     bool // asks for a stream; OpenAI format only

	images, documents int   // blocks charged at a fixed maximum
	discount          int64 // bytes of validated image and document data
	tools, schemas    int
	compactions       int // extra passes over the input
}

// reservation returns the arguments for reserve: the most a request with a body
// of size bytes can use.
func (m *modelRequest) reservation(size int) (models []string, input, output int64) {
	input = int64(size) - m.discount + int64(m.images)*maxImageTokens + int64(m.documents)*contextWindow +
		int64(m.schemas)*schemaOverhead
	if m.tools > 0 {
		input += toolsOverhead
	}
	// Each fallback model may run in turn.
	passes := int64(len(m.models) + m.compactions)
	return m.models, min(input, contextWindow) * passes, m.maxTokens * passes
}

func parseRequest(body []byte) (*modelRequest, error) {
	dec := jsontext.NewDecoder(bytes.NewBuffer(body), jsontext.AllowInvalidUTF8(true))
	req := &modelRequest{maxTokens: defaultMaxTokens}
	var model string
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '{' {
		return nil, errRequest
	}
	for dec.PeekKind() != '}' {
		t, err := dec.ReadToken()
		if err != nil {
			return nil, syntaxError(err)
		}
		name := t.String() // before the next call on dec voids t
		kind := dec.PeekKind()
		switch name {
		case "model":
			if kind != '"' {
				return nil, errModel
			}
			t, err := dec.ReadToken()
			if err != nil {
				return nil, syntaxError(err)
			}
			model = t.String()
			continue
		case "max_tokens":
			v, err := dec.ReadValue()
			if err != nil {
				return nil, syntaxError(err)
			}
			if req.maxTokens, err = strconv.ParseInt(string(v), 10, 64); err != nil || req.maxTokens < 0 || req.maxTokens > 1<<32 {
				return nil, errMaxTokens
			}
			continue
		case "thread", "mcp_servers":
			// A thread continues a conversation the provider holds.
			req.remote = req.remote || kind != 'n'
		case "fallbacks":
			req.anyModel = req.anyModel || kind != 'n' && kind != '['
		case "speed", "service_tier", "inference_geo":
			v, err := dec.ReadValue()
			if err != nil {
				return nil, syntaxError(err)
			}
			req.price(name, v)
			continue
		}
		content := name == "messages" || name == "system" || name == "metadata"
		if _, err := req.walk(dec, name, content); err != nil {
			return nil, syntaxError(err)
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, syntaxError(err)
	}
	if err := dec.SkipValue(); err != io.EOF { // exactly one value
		return nil, errRequest
	}
	if model == "" {
		return nil, errModel
	}
	req.models = append([]string{model}, req.models...)
	for _, m := range req.models {
		if !modelName.MatchString(m) {
			return nil, errModelName
		}
	}
	return req, nil
}

func syntaxError(err error) error {
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return errDuplicate
	}
	return errRequest
}

// price notes members that change the rate. service_tier auto and
// standard_only are both billed at standard prices.
func (m *modelRequest) price(name string, v jsontext.Value) {
	switch string(v) {
	case "null":
		return
	case `"standard"`:
		m.modifier = m.modifier || name != "speed"
	case `"auto"`, `"standard_only"`:
		m.modifier = m.modifier || name != "service_tier"
	case `"global"`:
		m.modifier = m.modifier || name != "inference_geo"
	default:
		m.modifier = true
	}
}

// node is what an object tells the object around it.
type node struct {
	typ, media string
	data       int64 // length of base64 data
	binary     bool  // data has the signature of an image or a PDF
}

// clientTools are types that only describe a tool to the model: the worker runs
// them. Tool search runs at the provider but looks only at the request's own
// tools. Anything else, web_search and code_execution included, reaches outside
// or runs another model, and is refused; unknown types are too.
var clientTools = []string{
	"bash_", "text_editor_", "memory_", "computer_", "browser_toolset_", "wait_", "tool_search_tool_",
}

func (m *modelRequest) tool(typ string) {
	m.tools++
	if typ == "" || typ == "custom" {
		return
	}
	m.schemas++
	m.serverTool = m.serverTool || !slices.ContainsFunc(clientTools, func(p string) bool { return strings.HasPrefix(typ, p) })
}

// walk collects what matters below the member called key. In content, "model"
// is text rather than configuration.
func (m *modelRequest) walk(dec *jsontext.Decoder, key string, content bool) (n node, err error) {
	switch dec.PeekKind() {
	case '[':
		if _, err := dec.ReadToken(); err != nil {
			return n, err
		}
		for dec.PeekKind() != ']' {
			if _, err := m.walk(dec, key, content); err != nil {
				return n, err
			}
		}
		_, err := dec.ReadToken()
		return n, err
	case '{':
	default:
		return n, dec.SkipValue()
	}
	if _, err := dec.ReadToken(); err != nil {
		return n, err
	}
	var source node
	for dec.PeekKind() != '}' {
		t, err := dec.ReadToken()
		if err != nil {
			return n, err
		}
		name, text := t.String(), dec.PeekKind() == '"'
		switch {
		case name == "input", name == "input_schema":
			// Arguments and schemas are data the provider does not act on.
			err = dec.SkipValue()
		case !content && (name == "speed" || name == "service_tier" || name == "inference_geo"):
			var v jsontext.Value
			if v, err = dec.ReadValue(); err == nil {
				m.price(name, v)
			}
		case text && name == "data" && key == "source":
			var v jsontext.Value
			if v, err = dec.ReadValue(); err == nil {
				n.data, n.binary = int64(len(v)), isBinary(v[1:len(v)-1])
			}
		case text && (name == "type" || name == "url" || name == "model" || name == "media_type"):
			if t, err = dec.ReadToken(); err != nil {
				return n, err
			}
			switch v := t.String(); {
			case name == "type":
				n.typ = v
			case name == "media_type":
				n.media = v
			case name == "url" && key == "source":
				m.urls = append(m.urls, v)
			case name == "model" && !content:
				m.models = append(m.models, v)
			}
		case name == "source":
			source, err = m.walk(dec, name, content)
		default:
			_, err = m.walk(dec, name, content)
		}
		if err != nil {
			return n, err
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return n, err
	}
	switch {
	case key == "tools", key == "definition": // tool_addition blocks define tools in messages
		m.tool(n.typ)
	case key == "source" && n.typ == "file", n.typ == "container_upload":
		m.remote = true
	case !content && strings.HasPrefix(n.typ, "compact"):
		m.compactions++
	case content && n.typ == "image":
		m.images++
		if source.typ == "base64" && source.binary && strings.HasPrefix(source.media, "image/") {
			m.discount += source.data
		}
	case content && n.typ == "document" && (source.typ == "url" || source.typ == "base64"):
		m.documents++
	}
	return n, nil
}

// isBinary checks that data is base64 of a supported image format. PDFs need
// no check: they are charged at the full window.
func isBinary(b64 []byte) bool {
	ok := false
	for _, magic := range []string{"iVBORw0KGgo", "/9j/", "R0lGOD", "UklGR"} { // PNG, JPEG, GIF, WebP
		ok = ok || bytes.HasPrefix(b64, []byte(magic))
	}
	for _, c := range b64 {
		ok = ok && (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=')
	}
	return ok
}

// checkRequest applies policy to a parsed request. message is safe to return.
func (g *gateway) checkRequest(m *modelRequest) (reason, message string) {
	switch {
	case m.anyModel || slices.ContainsFunc(m.models, func(model string) bool { return !api.ModelAllowed(g.policy, model) }):
		return "model_not_permitted", "a requested model is not permitted by policy"
	case m.serverTool:
		return "server_tool", "tools that run at the provider bypass egress policy and are not permitted"
	case m.remote:
		return "provider_state", "the request refers to servers, files or threads that the gateway cannot inspect"
	case m.unknown:
		return "unknown_option", "the request uses an option that the gateway does not know"
	case m.modifier && g.policy.Limits.MaxCostUSD >= 0:
		return "unpriced_modifier", "speed, service_tier or inference_geo has a value without a known price and a cost limit applies"
	}
	for _, raw := range m.urls {
		if !g.providerMayFetch(raw) {
			return "provider_fetch", "the request asks the provider to contact a host that egress policy does not permit"
		}
	}
	return "", ""
}

// providerMayFetch applies egress policy to a URL the provider would contact
// on the worker's behalf.
func (g *gateway) providerMayFetch(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	var ip netip.Addr
	host, ip, err := canonicalHost(u.Hostname())
	if err != nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	_, _, _, ok := g.decideLocked(host, ip, urlPort(u))
	return ok
}
