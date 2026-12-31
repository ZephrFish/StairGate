package network

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"slices"
	"strconv"
	"strings"
)

// The OpenAI Responses format, as Codex 0.180.0 sends it. Only POST
// /v1/responses is served: every other path either cannot be metered or gives
// access to data that the provider stores.

// responsesOutput is the documented maximum output of every current model. Codex
// sends no limit of its own, so each request reserves all of it.
const responsesOutput = 128_000

// parseResponses reads what the gateway needs to know about a request. Whatever
// it does not know is refused, because it might name a tool, stored data or a
// price that nobody checked.
func parseResponses(body []byte) (*modelRequest, error) {
	dec := jsontext.NewDecoder(bytes.NewBuffer(body), jsontext.AllowInvalidUTF8(true))
	req := &modelRequest{maxTokens: responsesOutput}
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '{' {
		return nil, errRequest
	}
	stored := true // the provider's default
	for dec.PeekKind() != '}' {
		t, err := dec.ReadToken()
		if err != nil {
			return nil, syntaxError(err)
		}
		name, kind := t.String(), dec.PeekKind()
		switch name {
		case "input":
			if err := req.responsesInput(dec); err != nil {
				return nil, syntaxError(err)
			}
			continue
		case "tools":
			if _, _, err := req.walkResponses(dec, name); err != nil {
				return nil, syntaxError(err)
			}
			continue
		}
		v, err := dec.ReadValue()
		if err != nil {
			return nil, syntaxError(err)
		}
		switch name {
		case "model":
			var model string
			if kind != '"' || json.Unmarshal(v, &model) != nil {
				return nil, errModel
			}
			if !modelName.MatchString(model) {
				return nil, errModelName
			}
			req.models = []string{model}
		case "max_output_tokens":
			if kind == 'n' {
				continue
			}
			if req.maxTokens, err = strconv.ParseInt(string(v), 10, 64); err != nil || req.maxTokens < 0 || req.maxTokens > 1<<32 {
				return nil, errMaxTokens
			}
		case "store":
			stored = kind != 'f'
		case "stream":
			req.stream = kind == 't'
		case "service_tier":
			// "auto" follows a setting of the account, which may be dearer. So
			// does null, which nothing can be put in place of without a rewrite.
			req.tier = true
			req.modifier = req.modifier || string(v) != `"default"`
		case "tool_choice":
			if kind == '{' {
				choice, ok := members(v)
				req.serverTool = req.serverTool || !ok || !clientResponsesTool(unquoted(choice["type"]), "")
			} else {
				req.unknown = req.unknown || kind != '"' && kind != 'n'
			}
		case "reasoning":
			req.reasoning(v)
		case "prompt_cache_options":
			if kind == 'n' {
				continue
			}
			o, ok := members(v)
			delete(o, "ttl")
			req.unknown = req.unknown || !ok || len(o) > 0
		case "instructions", "parallel_tool_calls", "stream_options", "include", "prompt_cache_key",
			"prompt_cache_retention", "text", "client_metadata", "metadata", "truncation", "temperature",
			"top_p", "top_logprobs", "safety_identifier", "user", "access_programs", "request_country":
		case "previous_response_id", "conversation", "prompt":
			req.remote = req.remote || kind != 'n'
		default:
			req.unknown = req.unknown || kind != 'n'
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, syntaxError(err)
	}
	if err := dec.SkipValue(); err != io.EOF { // exactly one value
		return nil, errRequest
	}
	if len(req.models) == 0 {
		return nil, errModel
	}
	req.remote = req.remote || stored
	return req, nil
}

// members returns the members of an object under their exact names, unlike
// encoding/json, which would also match other spellings.
func members(v jsontext.Value) (m map[string]jsontext.Value, ok bool) {
	dec := jsontext.NewDecoder(bytes.NewReader(v))
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '{' {
		return nil, false
	}
	m = map[string]jsontext.Value{}
	for dec.PeekKind() != '}' {
		t, err := dec.ReadToken()
		if err != nil {
			return nil, false
		}
		name := t.String()
		x, err := dec.ReadValue()
		if err != nil {
			return nil, false
		}
		m[name] = x.Clone()
	}
	return m, true
}

func unquoted(v jsontext.Value) (s string) {
	json.Unmarshal(v, &s) // leaves anything but a string empty
	return s
}

// reasoning refuses modes in which one request pays for several runs.
func (m *modelRequest) reasoning(v jsontext.Value) {
	if v.Kind() == 'n' {
		return
	}
	o, ok := members(v)
	if mode, set := o["mode"]; set && mode.Kind() != 'n' && string(mode) != `"standard"` {
		ok = false
	}
	for _, known := range []string{"effort", "summary", "context", "mode"} {
		delete(o, known)
	}
	m.unknown = m.unknown || !ok || len(o) > 0
}

// clientResponsesTool reports whether the worker itself runs a tool of this
// type. Everything else, such as web_search, mcp, file_search, code_interpreter
// and image_generation, runs at the provider and could reach the internet.
func clientResponsesTool(typ, execution string) bool {
	switch typ {
	case "function", "custom", "namespace", "local_shell", "apply_patch":
		return true
	case "tool_search":
		return execution == "client"
	}
	return false
}

// What an object holds itself.
const (
	hasRole = 1 << iota
	hasContent
	hasEncrypted
	hasArguments
	hasInput
	hasOutput
	hasAction
	hasTools
	hasReasoning
)

var holds = map[string]int{
	"role": hasRole, "content": hasContent, "encrypted_content": hasEncrypted, "arguments": hasArguments, "input": hasInput,
	"output": hasOutput, "action": hasAction, "tools": hasTools, "reasoning": hasReasoning,
}

// responsesItems lists the input items Codex sends, with what each must hold.
// Given only an ID, the provider would look the item up in what it has stored.
var responsesItems = map[string]int{
	"message":                 hasRole | hasContent,
	"agent_message":           hasContent,
	"reasoning":               hasEncrypted,
	"function_call":           hasArguments,
	"function_call_output":    hasOutput,
	"custom_tool_call":        hasInput,
	"custom_tool_call_output": hasOutput,
	"local_shell_call":        hasAction,
	"tool_search_call":        hasArguments,
	"tool_search_output":      hasTools,
	"additional_tools":        hasTools,
	"compaction":              hasEncrypted,
	"compaction_summary":      hasEncrypted,
	"context_compaction":      hasEncrypted,
	"configuration_update":    hasReasoning,
	"compaction_trigger":      0,
}

// responsesInput reads the conversation: a string or a list of items.
func (m *modelRequest) responsesInput(dec *jsontext.Decoder) error {
	if dec.PeekKind() == '"' {
		return dec.SkipValue()
	}
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '[' {
		return errRequest
	}
	for dec.PeekKind() != ']' {
		if dec.PeekKind() != '{' {
			m.unknown = true
		}
		typ, has, err := m.walkResponses(dec, "")
		if err != nil {
			return err
		}
		if typ == "" && has&hasRole != 0 {
			typ = "message" // without a role, the provider reads a reference to a stored item
		}
		need, known := responsesItems[typ]
		switch {
		case typ == "item_reference" || typ == "" || known && has&need != need:
			m.remote = true
		case !known:
			m.unknown = true
		case typ == "compaction_trigger":
			m.compactions++
		}
	}
	_, err := dec.ReadToken()
	return err
}

// walkResponses looks for tools, stored content and addresses at any depth.
// Codex declares its tools in an input item rather than at the top level, and
// may add more in later items.
func (m *modelRequest) walkResponses(dec *jsontext.Decoder, key string) (typ string, has int, err error) {
	switch dec.PeekKind() {
	case '[':
		if _, err := dec.ReadToken(); err != nil {
			return "", 0, err
		}
		for dec.PeekKind() != ']' {
			if _, _, err := m.walkResponses(dec, key); err != nil {
				return "", 0, err
			}
		}
		_, err := dec.ReadToken()
		return "", 0, err
	case '{':
	default:
		m.unknown = m.unknown || key == "tools" && dec.PeekKind() != 'n'
		return "", 0, dec.SkipValue()
	}
	if _, err := dec.ReadToken(); err != nil {
		return "", 0, err
	}
	var execution string
	for dec.PeekKind() != '}' {
		t, err := dec.ReadToken()
		if err != nil {
			return "", 0, err
		}
		name, kind := t.String(), dec.PeekKind()
		if kind != 'n' {
			has |= holds[name]
		}
		switch name {
		case "arguments", "parameters", "output_schema", "format":
			// Arguments and schemas are data the provider does not act on.
			err = dec.SkipValue()
		case "reasoning":
			var v jsontext.Value
			if v, err = dec.ReadValue(); err == nil {
				m.reasoning(v)
			}
		case "file_id", "container", "container_id", "connector_id", "server_url", "vector_store_ids":
			m.remote = m.remote || kind != 'n'
			err = dec.SkipValue()
		case "type", "execution", "image_url", "file_url", "audio_url", "video_url", "url", "file_data", "input_audio":
			if kind != '"' {
				_, _, err = m.walkResponses(dec, name)
				break
			}
			if t, err = dec.ReadToken(); err != nil {
				return "", 0, err
			}
			v := t.String()
			switch {
			case name == "type":
				typ = v
			case name == "execution":
				execution = v
			case name == "url" && !strings.HasSuffix(key, "_url"): // a citation, not something to fetch
			default: // the length of the data or its address says nothing about its cost
				m.documents++
				if name != "file_data" && !strings.HasPrefix(strings.ToLower(v), "data:") {
					m.urls = append(m.urls, v)
				}
			}
		default:
			_, _, err = m.walkResponses(dec, name)
		}
		if err != nil {
			return "", 0, err
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return "", 0, err
	}
	switch {
	case key == "tools":
		m.tools++
		m.serverTool = m.serverTool || !clientResponsesTool(typ, execution)
	case typ == "input_audio":
		m.documents++
	}
	return typ, has, nil
}

// standardTier asks for the standard price in a request that names none. With an
// API key the provider would otherwise use the project's setting. body is an
// object with at least one member.
func standardTier(body []byte) []byte {
	i := bytes.IndexByte(body, '{') + 1
	return slices.Concat(body[:i], []byte(`"service_tier":"default",`), body[i:])
}

// forwardedOpenAI is forwarded for this format.
func forwardedOpenAI(name string) bool {
	switch name {
	case "Accept", "User-Agent", "Originator", "Version", "Session-Id", "Thread-Id", "X-Client-Request-Id",
		"X-Openai-Internal-Codex-Responses-Lite", "X-Openai-Subagent", "X-Codex-Beta-Features", "X-Codex-Exclude",
		"X-Codex-Exclude-Stream-Fields", "X-Codex-Installation-Id", "X-Codex-Parent-Thread-Id", "X-Codex-Root-Turn-Id",
		"X-Codex-Turn-Metadata", "X-Codex-Turn-State", "X-Codex-Window-Id":
		return true
	}
	return false // X-Codex-Routing-Hint, for one, names a model and a price
}

type responsesUsage struct {
	Input   *int64 `json:"input_tokens"`
	Output  *int64 `json:"output_tokens"`
	Details struct {
		Cached int64 `json:"cached_tokens"`
		Write  int64 `json:"cache_write_tokens"`
	} `json:"input_tokens_details"`
}

type responsesResult struct {
	Tier  string          `json:"service_tier"`
	Usage *responsesUsage `json:"usage"`
}

// usage converts a report. Input includes what was cached, unlike in the
// Anthropic format.
func (r *responsesResult) usage() (u usage, ok bool) {
	w := r.Usage
	if w == nil || w.Input == nil || w.Output == nil {
		return u, false
	}
	for _, v := range []int64{*w.Input, *w.Output, w.Details.Cached, w.Details.Write} {
		if v < 0 || v > 1<<53 {
			return u, false
		}
	}
	u.cacheRead = min(w.Details.Cached, *w.Input)
	u.cacheWrite = min(w.Details.Write, *w.Input-u.cacheRead)
	u.in, u.out = *w.Input-u.cacheRead-u.cacheWrite, *w.Output
	u.modified = r.Tier != "" && r.Tier != "default" && r.Tier != "auto"
	return u, true
}

func (m *sseMeter) responsesEvent(data []byte) {
	if !bytes.Contains(data, []byte(`"usage"`)) {
		return
	}
	var e struct {
		Type     string          `json:"type"`
		Response responsesResult `json:"response"`
	}
	if json.Unmarshal(data, &e) != nil {
		return
	}
	switch e.Type {
	case "response.completed", "response.incomplete", "response.failed":
		if u, ok := e.Response.usage(); ok {
			m.usage, m.started, m.final, m.stopped = u, true, true, true
		}
	}
}

func parseResponsesUsage(body []byte) (usage, bool) {
	var r responsesResult
	if json.Unmarshal(body, &r) != nil {
		return usage{}, false
	}
	return r.usage()
}
