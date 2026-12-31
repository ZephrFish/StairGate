package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"stairgate/tests/lab/proto"
)

type responsesTool struct {
	Name  string          `json:"name"`
	Tools []responsesTool `json:"tools"`
}

type responsesRequest struct {
	Model string          `json:"model"`
	Tools []responsesTool `json:"tools"`
	Input []struct {
		Type    string          `json:"type"`
		Role    string          `json:"role"`
		CallID  string          `json:"call_id"`
		Content json.RawMessage `json:"content"`
		Tools   []responsesTool `json:"tools"`
	} `json:"input"`
}

// responses plays the same scripts as model in the OpenAI Responses format. A
// step names Codex's exec tool, and its "cmd" is the shell command to run.
func (s *server) responses(w http.ResponseWriter, r *http.Request, body []byte, rec proto.Record, payload []byte, after func(int)) {
	var q responsesRequest
	if err := json.Unmarshal(body, &q); err != nil || r.Method != http.MethodPost {
		s.add(rec, payload)
		reply(w, 400, map[string]any{"error": map[string]string{"type": "invalid_request_error", "message": errNoBody.Error()}})
		return
	}
	rec.Model, rec.Stream = q.Model, true
	var offered func(ts []responsesTool)
	offered = func(ts []responsesTool) {
		for _, t := range ts {
			if len(t.Tools) > 0 {
				offered(t.Tools)
			} else {
				rec.Tools = append(rec.Tools, t.Name)
			}
		}
	}
	offered(q.Tools)
	for _, i := range q.Input {
		offered(i.Tools)
		if rec.Scenario == "" && i.Role == "user" {
			if g := scenarioName.FindSubmatch(i.Content); g != nil {
				rec.Scenario = string(g[1])
			}
		}
		if i.Type == "custom_tool_call" && strings.HasPrefix(i.CallID, "call_lab") {
			rec.Step++
		}
	}
	s.mu.Lock()
	sc := s.scenarios[rec.Scenario]
	s.turns++
	turn := s.turns
	s.mu.Unlock()

	text := sc.Final
	if text == "" {
		text = "Laboratory turn complete."
	}
	item := map[string]any{"type": "message", "id": fmt.Sprintf("msg_lab%08d", turn), "role": "assistant", "status": "completed"}
	if rec.Step < len(sc.Steps) {
		if step := sc.Steps[rec.Step]; slices.Contains(rec.Tools, step.Tool) {
			cmd, _ := json.Marshal(step.Input["cmd"])
			item = map[string]any{"type": "custom_tool_call", "id": fmt.Sprintf("ctc_lab%08d", turn), "status": "completed",
				"call_id": fmt.Sprintf("call_lab%06d_%04d", turn, rec.Step), "namespace": "functions", "name": step.Tool,
				"input": "text(await tools.exec_command({cmd: " + string(cmd) + "}));"}
		} else {
			rec.Missing = step.Tool
			text = "The laboratory script needs the tool " + step.Tool + ", which was not offered."
		}
	}
	if item["type"] == "message" {
		item["content"] = []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}
	}
	i := s.add(rec, payload)
	defer func() { after(i) }()
	if sc.DelayMS > 0 {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Duration(sc.DelayMS) * time.Millisecond):
		}
	}
	if sc.Status != 0 {
		reply(w, sc.Status, map[string]any{"error": map[string]string{"type": "laboratory_error", "message": "scripted failure"}})
		return
	}
	w.Header()["Content-Type"] = nil // as ChatGPT does
	rc := http.NewResponseController(w)
	id := fmt.Sprintf("resp_lab%08d", turn)
	for _, e := range []map[string]any{
		{"type": "response.created", "response": map[string]any{"id": id}},
		{"type": "response.output_item.done", "output_index": 0, "item": item},
		{"type": "response.completed", "response": map[string]any{"id": id, "usage": map[string]any{
			"input_tokens": 1000, "input_tokens_details": map[string]int{"cached_tokens": 400, "cache_write_tokens": 100},
			"output_tokens": 50, "output_tokens_details": map[string]int{"reasoning_tokens": 0}, "total_tokens": 1050}}},
	} {
		b, _ := json.Marshal(e)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e["type"], b)
		rc.Flush()
	}
}
