package network

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"stairgate/internal/api"
)

func openAIConfig(upstream string) api.GatewayConfig {
	p := testPolicy()
	p.Models = [][]string{{"gpt-*"}}
	return api.GatewayConfig{Upstream: upstream, AuthScheme: "chatgpt", API: api.APIOpenAI, Account: "acc-1", Policy: p}
}

func responsesBody(input, extra string) string {
	return `{"model":"gpt-6.2-sol","store":false,"stream":true,"input":[` + input + `]` + extra + `}`
}

const completed = `event: response.created
data: {"type":"response.created","response":{"id":"r","usage":null}}

event: response.completed
data: {"type":"response.completed","response":{"id":"r","service_tier":"default","usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":60,"cache_write_tokens":30},"output_tokens":7}}}

`

func TestResponsesRelay(t *testing.T) {
	var path string
	p := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, completed)
	})
	c := start(t, openAIConfig(p.URL+"/backend-api/codex"), testOptions())
	resp := c.post("/v1/responses", responsesBody(`{"type":"message","role":"user","content":[{"type":"input_text","text":"hi `+githubToken+`"}]}`, ""),
		"Authorization", "Bearer "+workerToken, "User-Agent", "codex_exec/1", "X-Codex-Window-Id", "w", "Cookie", "a=b", "X-Codex-Routing-Hint", "model=gpt-6.2-astra;tier=priority", "Content-Type", "text/plain",
		"Chatgpt-Account-Id", "someone-else", "X-Other", "v")
	if got := text(resp); resp.StatusCode != 200 || got != completed {
		t.Fatal(resp.Status, got)
	}
	h := p.header
	if path != "/backend-api/codex/responses" || h.Get("Authorization") != "Bearer "+credential || h.Get("Chatgpt-Account-Id") != "acc-1" {
		t.Errorf("path %q, headers %v", path, h)
	}
	if h.Get("User-Agent") != "codex_exec/1" || h.Get("X-Codex-Window-Id") != "w" || h.Get("Cookie")+h.Get("X-Other")+h.Get("X-Codex-Routing-Hint") != "" || h.Get("Content-Type") != "application/json" {
		t.Errorf("headers %v", h)
	}
	if strings.Contains(p.bodies[0], githubToken) {
		t.Error("a credential reached the provider")
	}
	u := c.await("usage", func(m api.Message) bool { return m.Usage != nil && m.Usage.OutputTokens > 0 }).Usage
	if u.InputTokens != 10 || u.CacheReadTokens != 60 || u.CacheWriteTokens != 30 || u.OutputTokens != 7 {
		t.Errorf("usage %+v", u)
	}
}

func TestResponsesRequestChecks(t *testing.T) {
	calls := 0
	p := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, completed)
	})
	cfg := openAIConfig(p.URL)
	cfg.Policy.Limits.MaxCostUSD = 1000
	cfg.Prices = map[string]api.Price{"gpt-6.2-sol": {Input: 1, Output: 1}}
	c := start(t, cfg, testOptions())
	user := func(content string) string { return `{"type":"message","role":"user","content":[` + content + `]}` }
	tools := func(list string) string {
		return `{"type":"additional_tools","role":"developer","tools":[` + list + `]}`
	}
	hosted := []string{"web_search", "web_search_preview", "file_search", "code_interpreter", "image_generation", "mcp", "computer_use_preview", "shell", "tool_search", "something_new"}

	type tc struct {
		name, body string
		ok         bool
	}
	cases := []tc{
		{"codex tools", responsesBody(tools(`{"type":"namespace","name":"functions","tools":[{"type":"custom","name":"exec","format":{"type":"grammar"}},{"type":"function","name":"wait","parameters":{"type":"object","properties":{"tools":{"type":"mcp"},"file_id":{"type":"string"}}}}]},{"type":"tool_search","execution":"client"}`), ""), true},
		{"tool history", responsesBody(`{"type":"function_call","call_id":"c","name":"f","arguments":"{\"file_id\":\"x\"}"},{"type":"function_call_output","call_id":"c","output":"ok"}`, ""), true},
		{"citation", responsesBody(`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"x","annotations":[{"type":"url_citation","url":"https://evil.test/"}]}]}`, ""), true},
		{"inline image", responsesBody(user(`{"type":"input_image","image_url":"data:image/png;base64,iVBORw0KGgo="}`), ""), true},
		{"function choice", responsesBody(user(`{"type":"input_text","text":"x"}`), `,"tool_choice":{"type":"function","name":"f"}`), true},
		{"hosted choice", responsesBody(user(`{"type":"input_text","text":"x"}`), `,"tool_choice":{"type":"web_search"}`), false},
		{"remote image", responsesBody(user(`{"type":"input_image","image_url":"https://evil.test/?q=secret"}`), ""), false},
		{"remote image object", responsesBody(user(`{"type":"input_image","image_url":{"url":"https://evil.test/?q=secret"}}`), ""), false},
		{"remote file", responsesBody(user(`{"type":"input_file","file_url":"https://evil.test/"}`), ""), false},
		{"image from a tool", responsesBody(`{"type":"function_call_output","call_id":"c","output":[{"type":"input_image","image_url":"https://evil.test/"}]}`, ""), false},
		{"stored file", responsesBody(user(`{"type":"input_file","file_id":"file-1"}`), ""), false},
		{"stored item without a type", responsesBody(`{"id":"msg_1"}`, ""), false},
		{"message by ID", responsesBody(`{"type":"message","id":"msg_1"}`, ""), false},
		{"reasoning by ID", responsesBody(`{"type":"reasoning","id":"rs_1","summary":[]}`, ""), false},
		{"reasoning", responsesBody(`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"Zm9v"}`, ""), true},
		{"message without a type", responsesBody(`{"role":"user","content":"x"}`, ""), true},
		{"generated image by ID", responsesBody(`{"type":"image_generation_call","id":"ig_1"}`, ""), false},
		{"unknown item", responsesBody(`{"type":"invented","content":"x"}`, ""), false},
		{"scalar item", responsesBody(`"msg_1"`, ""), false},
		{"stored comparison", responsesBody("", `,"prompt_cache_options":{"comparison_response_id":"resp_1"}`), false},
		{"cache time", responsesBody("", `,"prompt_cache_options":{"ttl":"30m"}`), true},
		{"effort", responsesBody("", `,"reasoning":{"effort":"low","context":"all_turns"}`), true},
		{"pro mode", responsesBody("", `,"reasoning":{"mode":"pro"}`), false},
		{"pro mode in an item", responsesBody(`{"type":"configuration_update","reasoning":{"mode":"pro"}}`, ""), false},
		{"hosted choice in disguise", responsesBody("", `,"tool_choice":{"type":"web_search","Type":"function"}`), false},
		{"tool by name", responsesBody("", `,"tools":["web_search"]`), false},
		{"null tier", responsesBody("", `,"service_tier":null`), false},
		{"stored item", responsesBody(`{"type":"item_reference","id":"msg_1"}`, ""), false},
		{"stored conversation", responsesBody("", `,"previous_response_id":"resp_1"`), false},
		{"conversation", responsesBody("", `,"conversation":"conv_1"`), false},
		{"stored prompt", responsesBody("", `,"prompt":{"id":"p"}`), false},
		{"background", responsesBody("", `,"background":true`), false},
		{"unknown member", responsesBody("", `,"invented":1`), false},
		{"stored answer", strings.Replace(responsesBody("", ""), `"store":false`, `"store":true`, 1), false},
		{"stored by default", strings.Replace(responsesBody("", ""), `"store":false,`, "", 1), false},
		{"dearer tier", responsesBody("", `,"service_tier":"priority"`), false},
		{"other model", strings.Replace(responsesBody("", ""), "gpt-6.2-sol", "claude-x", 1), false},
		{"unpriced model", strings.Replace(responsesBody("", ""), "gpt-6.2-sol", "gpt-6.2-sol-pro", 1), false},
		{"duplicate member", responsesBody("", `,"tools":[],"tools":[{"type":"mcp"}]`), false},
		{"nested duplicate", responsesBody(tools(`{"type":"mcp","type":"function"}`), ""), false},
	}
	for _, typ := range hosted {
		one := fmt.Sprintf(`{"type":%q}`, typ)
		cases = append(cases,
			tc{typ + " at the top", responsesBody("", `,"tools":[`+one+`]`), false},
			tc{typ + " in the input", responsesBody(tools(one), ""), false},
			tc{typ + " in a namespace", responsesBody(tools(`{"type":"namespace","name":"n","tools":[`+one+`]}`), ""), false},
			tc{typ + " in search output", responsesBody(`{"type":"tool_search_output","call_id":"c","execution":"client","tools":[`+one+`]}`, ""), false})
	}
	for _, x := range cases {
		before := calls
		resp := c.post("/v1/responses", x.body, "Authorization", "Bearer "+workerToken)
		if got := text(resp); (resp.StatusCode == 200) != x.ok || (calls > before) != x.ok {
			t.Errorf("%s: %s, forwarded %v: %.200s", x.name, resp.Status, calls > before, got)
		}
	}
	for _, path := range []string{"/v1/messages", "/v1/responses/compact", "/v1/responses/resp_1", "/v1/files", "/v1/models", "/v1/realtime", "/api/event_logging/batch"} {
		if resp := c.post(path, message(""), "Authorization", "Bearer "+workerToken); resp.StatusCode != 403 {
			t.Errorf("%s: %s", path, resp.Status)
		}
	}
}

// With an API key, a request that names no tier would follow a project setting.
func TestStandardTierIsRequested(t *testing.T) {
	for scheme, want := range map[string]int{"bearer": 1, "chatgpt": 0} {
		p := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, completed)
		})
		cfg := openAIConfig(p.URL)
		cfg.AuthScheme = scheme
		c := start(t, cfg, testOptions())
		for _, extra := range []string{"", `,"service_tier":"default"`} {
			if resp := c.post("/v1/responses", responsesBody("", extra), "Authorization", "Bearer "+workerToken); resp.StatusCode != 200 {
				t.Fatal(resp.Status, text(resp))
			}
		}
		if n := strings.Count(p.bodies[0], `"service_tier":"default"`); n != want {
			t.Errorf("%s: %d tiers added", scheme, n)
		}
		if n := strings.Count(p.bodies[1], `"service_tier"`); n != 1 {
			t.Errorf("%s: %d tiers sent", scheme, n)
		}
		if _, err := parseResponses([]byte(p.bodies[0])); err != nil {
			t.Error(err)
		}
	}
}

func TestQueryIsRefused(t *testing.T) {
	c := start(t, openAIConfig("http://127.0.0.1:1"), testOptions())
	for _, q := range []string{"?service_tier=priority", "?"} {
		if resp := c.post("/v1/responses"+q, responsesBody("", ""), "Authorization", "Bearer "+workerToken); resp.StatusCode != 403 {
			t.Errorf("%q: %s", q, resp.Status)
		}
	}
}

func TestAccountIsNotShownToTheWorker(t *testing.T) {
	const account = "0c1f7e52-account"
	p := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Echo", account)
		for _, part := range []string{"data: " + account[:5], account[5:] + " " + credential + "\n\n", completed} {
			io.WriteString(w, part)
			w.(http.Flusher).Flush()
		}
	})
	cfg := openAIConfig(p.URL)
	cfg.Account = account
	c := start(t, cfg, testOptions())
	resp := c.post("/v1/responses", responsesBody("", ""), "Authorization", "Bearer "+workerToken)
	got := text(resp)
	if resp.StatusCode != 200 || strings.Contains(got, account) || strings.Contains(got, credential) || !strings.HasSuffix(got, completed) || resp.Header.Get("X-Echo") != "" {
		t.Errorf("%s %v %q", resp.Status, resp.Header, got)
	}
}

// ChatGPT does not label its streams. They must still be passed on as they
// arrive, and metered.
func TestUnlabelledStream(t *testing.T) {
	more := make(chan struct{})
	p := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Type"] = nil
		io.WriteString(w, "event: first\n\n")
		w.(http.Flusher).Flush()
		<-more
		io.WriteString(w, completed)
	})
	c := start(t, openAIConfig(p.URL), testOptions())
	resp := c.post("/v1/responses", responsesBody("", ""), "Authorization", "Bearer "+workerToken)
	first := make([]byte, len("event: first\n\n"))
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatal(err)
	}
	close(more)
	text(resp)
	u := c.await("usage", func(m api.Message) bool { return m.Usage != nil && m.Usage.OutputTokens > 0 }).Usage
	if u.OutputTokens != 7 || u.CacheReadTokens != 60 {
		t.Errorf("usage %+v", u)
	}
}

func TestResponsesNeedsItsOwnGateway(t *testing.T) {
	p := newProvider(t, jsonUsage)
	c := start(t, api.GatewayConfig{Upstream: p.URL}, testOptions())
	if resp := c.post("/v1/responses", responsesBody("", ""), "X-Api-Key", workerToken); resp.StatusCode != 403 {
		t.Error(resp.Status)
	}
}

func TestResponsesReservation(t *testing.T) {
	for name, tc := range map[string]struct {
		body          string
		input, output int64
	}{
		"no limit":  {responsesBody("", ""), 80, responsesOutput},
		"own limit": {responsesBody("", `,"max_output_tokens":500`), 100, 500},
		"summary":   {responsesBody(`{"type":"compaction_trigger"}`, ""), 2 * 110, 2 * responsesOutput},
		"file":      {responsesBody(`{"role":"user","content":[{"type":"input_file","file_url":"https://a.test/"}]}`, ""), contextWindow, responsesOutput},
		"image":     {responsesBody(`{"type":"input_image","image_url":"data:image/png;base64,AAAA"}`, ""), contextWindow, responsesOutput},
	} {
		r, err := parseResponses([]byte(tc.body))
		if err != nil {
			t.Fatal(name, err)
		}
		if _, in, out := r.reservation(len(tc.body)); in < tc.input/2 || in > tc.input || out != tc.output {
			t.Errorf("%s: reserves %d and %d", name, in, out)
		}
	}
}

func TestResponsesWithoutUsageAreChargedInFull(t *testing.T) {
	p := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"usage\":null}}\n\n")
	})
	c := start(t, openAIConfig(p.URL), testOptions())
	text(c.post("/v1/responses", responsesBody("", ""), "Authorization", "Bearer "+workerToken))
	c.await("full charge", func(m api.Message) bool { return m.Usage != nil && m.Usage.OutputTokens == responsesOutput })
}

func TestLongContextPrices(t *testing.T) {
	g := &gateway{prices: map[string]api.Price{"gpt-6": {Input: 2, Output: 10, CacheRead: 1, LongOver: 1000, LongInput: 2, LongOutput: 1.5}}}
	p, ok := g.price("gpt-6-2026-12-01")
	if !ok {
		t.Fatal("a dated name has the price of its model")
	}
	if got := (tokens{in: 500, cacheRead: 500, out: 100}).cost(p) * 1e6; got != 2*500+500+1000 {
		t.Errorf("short: %v", got)
	}
	if got := (tokens{in: 501, cacheRead: 500, out: 100}).cost(p) * 1e6; got != 4*501+2*500+1500 {
		t.Errorf("long: %v", got)
	}
	if _, ok := g.price("gpt-6-pro"); ok {
		t.Error("a dearer variant got the price of its base model")
	}
}
