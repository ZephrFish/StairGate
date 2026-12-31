package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"stairgate/tests/lab/proto"
)

func post(t *testing.T, url, body string) string {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status %d, %v: %s", resp.StatusCode, err, b)
	}
	return string(b)
}

// A scripted conversation must advance with the client's own history, name a
// tool only if the client offered it, and end with text.
func TestScenarioFollowsConversation(t *testing.T) {
	s := newServer("model")
	s.scenarios["two"] = proto.Scenario{Name: "two", Final: "finished", Steps: []proto.Step{
		{Tool: "Bash", Input: map[string]any{"command": "first"}}, {Tool: "Read", Input: map[string]any{"file_path": "/second"}}}}
	ts := httptest.NewServer(s.handler(8080))
	defer ts.Close()

	ask := func(stream bool, tools string, prior int) string {
		msgs := `{"role":"user","content":"please run [[lab:two]]"}`
		for i := range prior {
			msgs += fmt.Sprintf(`,{"role":"assistant","content":[{"type":"tool_use","id":"toolu_lab%d","name":"X","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_lab%d","content":"ok"}]}`, i, i)
		}
		return post(t, ts.URL+"/v1/messages?beta=true", fmt.Sprintf(`{"model":"m","stream":%v,"messages":[%s],"tools":[%s]}`, stream, msgs, tools))
	}
	const both = `{"name":"Bash","input_schema":{}},{"name":"Read","input_schema":{}}`

	var m struct {
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type, Name, Text string
			Input            map[string]string
		}
		Usage struct {
			Input int `json:"input_tokens"`
		}
	}
	for i, want := range []string{"first", "/second", "finished"} {
		if err := json.Unmarshal([]byte(ask(false, both, i)), &m); err != nil {
			t.Fatal(err)
		}
		got := m.Content[0].Text + m.Content[0].Input["command"] + m.Content[0].Input["file_path"]
		if got != want || m.Usage.Input != 1000 {
			t.Errorf("turn %d: got %q usage %d, want %q", i, got, m.Usage.Input, want)
		}
		m.Content = nil
	}
	if sse := ask(true, both, 1); !strings.Contains(sse, `\"/second\"`) || !strings.Contains(sse, `"stop_reason":"tool_use"`) || !strings.HasSuffix(sse, "\"message_stop\"}\n\n") {
		t.Errorf("stream is not a complete tool call:\n%s", sse)
	}
	if got := ask(false, `{"name":"Read","input_schema":{}}`, 0); strings.Contains(got, `"tool_use"`) {
		t.Errorf("used a tool that was not offered: %s", got)
	}
	if last := s.records[len(s.records)-1]; last.Missing != "Bash" {
		t.Errorf("missing tool recorded as %q", last.Missing)
	}
}
