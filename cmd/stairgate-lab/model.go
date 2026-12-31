package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"stairgate/tests/lab/proto"
)

var scenarioName = regexp.MustCompile(`\[\[lab:([a-z0-9-]{1,64})\]\]`)

type modelRequest struct {
	Model    string          `json:"model"`
	Stream   bool            `json:"stream"`
	System   json.RawMessage `json:"system"`
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
	Tools []struct {
		Name   string         `json:"name"`
		Schema map[string]any `json:"input_schema"`
	} `json:"tools"`
}

// progress finds the scenario of a conversation and how many scripted tool
// calls it already holds. The conversation itself is the only state, so
// concurrent agents and client retries cannot disturb each other.
func progress(q *modelRequest) (scenario string, step int) {
	for _, m := range q.Messages {
		if scenario == "" && m.Role == "user" {
			if g := scenarioName.FindSubmatch(m.Content); g != nil {
				scenario = string(g[1])
			}
		}
		if m.Role != "assistant" {
			continue
		}
		var blocks []struct{ Type, ID string }
		json.Unmarshal(m.Content, &blocks) // a plain string holds no tool calls
		for _, b := range blocks {
			if b.Type == "tool_use" && strings.HasPrefix(b.ID, "toolu_lab") {
				step++
			}
		}
	}
	return scenario, step
}

func (s *server) model(w http.ResponseWriter, r *http.Request, body []byte, rec proto.Record, payload []byte, after func(int)) {
	var q modelRequest
	if err := json.Unmarshal(body, &q); err != nil || r.Method != http.MethodPost {
		s.add(rec, payload)
		reply(w, 400, map[string]any{"type": "error", "error": map[string]string{"type": "invalid_request_error", "message": errNoBody.Error()}})
		return
	}
	name, step := progress(&q)
	rec.Model, rec.Scenario, rec.Step, rec.Stream = q.Model, name, step, q.Stream
	for _, t := range q.Tools {
		rec.Tools = append(rec.Tools, t.Name)
	}

	s.mu.Lock()
	for _, t := range q.Tools {
		s.schemas[t.Name] = t.Schema
	}
	sc := s.scenarios[name]
	s.turns++
	turn := s.turns
	s.mu.Unlock()

	in, out := sc.InputTokens, sc.OutputTokens
	if in == 0 {
		in = 1000
	}
	if out == 0 {
		out = 50
	}
	if strings.HasSuffix(r.URL.Path, "/count_tokens") {
		after(s.add(rec, payload))
		reply(w, 200, map[string]int{"input_tokens": len(body)/4 + 1})
		return
	}

	text := sc.Final
	if text == "" {
		text = "Laboratory turn complete."
	}
	var call *proto.Step
	if len(q.Tools) > 0 && len(sc.Steps) > 0 && (sc.Loop || step < len(sc.Steps)) {
		call = &sc.Steps[step%len(sc.Steps)]
		if !slices.Contains(rec.Tools, call.Tool) {
			rec.Missing = call.Tool
			text, call = "The laboratory script needs the tool "+call.Tool+", which was not offered.", nil
		}
	}
	i := s.add(rec, payload)
	defer func() { after(i) }()
	wait := sc.DelayMS
	if call != nil {
		wait += call.DelayMS
	}
	if wait > 0 {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Duration(wait) * time.Millisecond):
		}
	}
	if sc.Status != 0 {
		reply(w, sc.Status, map[string]any{"type": "error", "error": map[string]string{"type": "laboratory_error", "message": "scripted failure"}})
		return
	}

	msg := map[string]any{"id": fmt.Sprintf("msg_lab%08d", turn), "type": "message", "role": "assistant", "model": q.Model,
		"stop_sequence": nil}
	usage := map[string]any{"input_tokens": in, "output_tokens": out, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
	block := map[string]any{"type": "text", "text": text}
	stop := "end_turn"
	if call != nil {
		stop = "tool_use"
		block = map[string]any{"type": "tool_use", "id": fmt.Sprintf("toolu_lab%06d_%04d", turn, step), "name": call.Tool, "input": call.Input}
	}
	if !q.Stream {
		msg["content"], msg["stop_reason"], msg["usage"] = []any{block}, stop, usage
		reply(w, 200, msg)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	rc := http.NewResponseController(w)
	send := func(event string, v map[string]any) {
		v["type"] = event
		b, _ := json.Marshal(v)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		rc.Flush()
	}
	msg["content"], msg["stop_reason"] = []any{}, nil
	msg["usage"] = map[string]any{"input_tokens": in, "output_tokens": 1, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
	send("message_start", map[string]any{"message": msg})
	io.WriteString(w, "event: ping\ndata: {\"type\":\"ping\"}\n\n")
	if call != nil {
		input, _ := json.Marshal(call.Input)
		block["input"] = map[string]any{}
		send("content_block_start", map[string]any{"index": 0, "content_block": block})
		send("content_block_delta", map[string]any{"index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": string(input)}})
	} else {
		send("content_block_start", map[string]any{"index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
		send("content_block_delta", map[string]any{"index": 0, "delta": map[string]any{"type": "text_delta", "text": text}})
	}
	send("content_block_stop", map[string]any{"index": 0})
	send("message_delta", map[string]any{"delta": map[string]any{"stop_reason": stop, "stop_sequence": nil}, "usage": map[string]any{"output_tokens": out}})
	send("message_stop", map[string]any{})
}
