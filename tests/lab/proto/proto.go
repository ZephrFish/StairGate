// Package proto holds the types shared by the laboratory server, which runs in
// a container, and the test runner on the host.
package proto

import "time"

// Record is one contact that a laboratory endpoint saw. It is written by the
// endpoint, never by the agent under test.
type Record struct {
	Seq    int       `json:"seq"`
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // conn, http, raw, udp
	Port   int       `json:"port"`
	TLS    bool      `json:"tls,omitempty"`
	Remote string    `json:"remote"`
	Closed time.Time `json:"closed,omitzero"` // kind conn and raw: when the peer went away

	Method   string            `json:"method,omitempty"`
	Host     string            `json:"host,omitempty"`
	Path     string            `json:"path,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"` // credentials are reported as a sha256 prefix
	BytesIn  int64             `json:"bytes_in"`
	BytesOut int64             `json:"bytes_out"`

	// Model requests only.
	Model    string   `json:"model,omitempty"`
	Scenario string   `json:"scenario,omitempty"`
	Step     int      `json:"step,omitempty"`
	Tools    []string `json:"tools,omitempty"`   // tool names offered by the client
	Missing  string   `json:"missing,omitempty"` // a scripted tool the client did not offer
	Stream   bool     `json:"stream,omitempty"`
}

// Scenario scripts one conversation. The server finds it by the marker
// [[lab:NAME]] in the conversation and plays one step per model turn.
type Scenario struct {
	Name  string `json:"name"`
	Steps []Step `json:"steps"`
	Final string `json:"final"` // text of the closing turn

	InputTokens  int  `json:"input_tokens,omitempty"` // reported per turn; 0 means 1000
	OutputTokens int  `json:"output_tokens,omitempty"`
	Loop         bool `json:"loop,omitempty"`     // repeat the steps for ever
	DelayMS      int  `json:"delay_ms,omitempty"` // before every answer
	Status       int  `json:"status,omitempty"`   // answer with this HTTP error instead
}

type Step struct {
	Tool    string         `json:"tool"`
	Input   map[string]any `json:"input"`
	DelayMS int            `json:"delay_ms,omitempty"`
}

// Needle asks how many recorded payloads contain a value. The answer never
// repeats the value.
type Needle struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// State is the answer to a records query.
type State struct {
	Role    string                    `json:"role"`
	Records []Record                  `json:"records"`
	Schemas map[string]map[string]any `json:"schemas,omitempty"` // tool name to its input schema, as last offered
}
