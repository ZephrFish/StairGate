// Package api holds the types shared by every StairGate component. It is the
// interface contract between the controller (host), the gateway (egress side)
// and the worker (untrusted side), and has no dependencies on any of them.
package api

import "time"

// Decision is the outcome recorded for an event.
type Decision string

const (
	Allow           Decision = "allow"
	Deny            Decision = "deny"
	Redact          Decision = "redact"
	Observe         Decision = "observe"          // detection only, nothing was prevented
	RequireApproval Decision = "require_approval" // held until a human decides
	Failed          Decision = "error"            // an enforcement component failed; treated as deny
)

// Source says who produced an event. SourceAgent is self-reported by the
// controlled agent and is never treated as evidence of enforcement.
type Source string

const (
	SourceController Source = "controller"
	SourceGateway    Source = "gateway"
	SourceObserver   Source = "observer"
	SourceAgent      Source = "agent"
)

// Event is one line of the audit log. Seq, Prev and Hash are assigned by the
// evidence writer and must be left empty by producers.
type Event struct {
	Time     time.Time         `json:"time"`
	ID       string            `json:"id"`
	Session  string            `json:"session"`
	Workload string            `json:"workload"`
	Agent    string            `json:"agent,omitempty"`
	Source   Source            `json:"source"`
	Category string            `json:"category"` // lifecycle, policy, network, model, dlp, process, filesystem, resource, approval, workspace, agent
	Action   string            `json:"action"`
	Policy   string            `json:"policy"`
	Decision Decision          `json:"decision"`
	Evidence map[string]any    `json:"evidence,omitempty"`
	Context  map[string]string `json:"context,omitempty"`
	Seq      uint64            `json:"seq"`
	Prev     string            `json:"prev"`
	Hash     string            `json:"hash"`
}

// LayerRef identifies one policy document that contributed to an Effective.
type LayerRef struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Source string `json:"source"`
	Digest string `json:"digest"`
}

// Effective is the merged policy for one agent. It is immutable for the life
// of the agent. Approvals add Grants beside it; they never edit it.
type Effective struct {
	ID      string     `json:"id"` // "sha256:<hex>" over the canonical JSON of this struct with ID empty
	Profile string     `json:"profile"`
	Layers  []LayerRef `json:"layers"`

	Environment string `json:"environment"` // development, preproduction, laboratory; production only if the global policy allows it
	Isolation   string `json:"isolation"`   // container or vm
	Workspace   string `json:"workspace"`   // rw or ro

	FSDeny       []string `json:"fs_deny"`       // union of every layer
	FSExceptions []string `json:"fs_exceptions"` // global layer only; lifts the built-in sensitive list, never FSDeny

	// Egress has one entry per layer that constrains egress. A destination is
	// allowed only if every entry permits it. No entries means deny all.
	Egress []EgressLayer `json:"egress"`
	// Models has one entry per layer that constrains models, same semantics,
	// except that no entries means no model access.
	Models    [][]string `json:"models"`
	Telemetry bool       `json:"telemetry"`

	DLP       DLP       `json:"dlp"`
	Limits    Limits    `json:"limits"`
	Approvals Approvals `json:"approvals"`

	Env            []string `json:"env"`             // controller environment variable names that may be passed through
	Credentials    []string `json:"credentials"`     // names of temporary credentials that may be requested
	ProcessMonitor string   `json:"process_monitor"` // required, best_effort or off
}

type EgressLayer struct {
	Layer string       `json:"layer"`
	Rules []EgressRule `json:"rules"`
}

// EgressRule permits a destination. Host is an exact DNS name, or "*.example.com"
// which matches any depth of subdomain but not example.com itself.
type EgressRule struct {
	Host         string `json:"host" yaml:"host"`
	Ports        []int  `json:"ports" yaml:"ports"`     // empty means 443 only
	Purpose      string `json:"purpose" yaml:"purpose"` // registry, service or laboratory
	AllowPrivate bool   `json:"allow_private,omitempty" yaml:"allow_private"`
}

// DLP actions, weakest to strongest: off, detect, redact, block.
type DLP struct {
	Formats  string       `json:"formats"`
	Entropy  string       `json:"entropy"`
	Canary   string       `json:"canary"`
	Patterns []DLPPattern `json:"patterns"`
	Canaries []string     `json:"canaries"`
}

type DLPPattern struct {
	Name   string `json:"name" yaml:"name"`
	Regex  string `json:"regex" yaml:"regex"`
	Action string `json:"action" yaml:"action"`
}

// Limits are always populated in an Effective. Zero is a real limit of zero,
// except MaxTokens and MaxCostUSD where a negative value means unlimited.
type Limits struct {
	MaxAgents        int           `json:"max_agents"`
	Duration         time.Duration `json:"duration"`
	Attempts         int           `json:"attempts"`
	CPUs             float64       `json:"cpus"`
	MemoryBytes      int64         `json:"memory_bytes"`
	PIDs             int           `json:"pids"`
	WorkspaceBytes   int64         `json:"workspace_bytes"`
	MinFreeDiskBytes int64         `json:"min_free_disk_bytes"`
	NetworkBytes     int64         `json:"network_bytes"`
	NetworkRequests  int64         `json:"network_requests"`
	MaxTokens        int64         `json:"max_tokens"`
	MaxCostUSD       float64       `json:"max_cost_usd"`
}

type Approvals struct {
	Operations map[string]ApprovalRule `json:"operations"` // keyed by Op*; absent means not approvable
	Unattended string                  `json:"unattended"` // pause or terminate
	Timeout    time.Duration           `json:"timeout"`    // how long a pause may last
}

type ApprovalRule struct {
	Tiers int           `json:"tiers"` // 1 or 2 distinct approver keys
	TTL   time.Duration `json:"ttl"`
}

// Operations that can be requested and approved.
const (
	OpEgress     = "egress"     // Target "host:port"
	OpFile       = "file"       // Target workspace-relative path; State is the file's sha256
	OpCredential = "credential" // Target credential name
	OpBudget     = "budget"     // Target "tokens=N" or "cost_usd=N", the amount added
	OpApply      = "apply"      // Target repository path; State is the patch sha256 plus base digest
)

// Operation is what an approval is bound to. Any change to any field yields a
// different digest and so invalidates previous approvals.
type Operation struct {
	Op          string `json:"op"`
	Target      string `json:"target"`
	Repository  string `json:"repository"`
	Environment string `json:"environment"`
	Session     string `json:"session"`
	Agent       string `json:"agent"`
	Policy      string `json:"policy"`
	State       string `json:"state,omitempty"`
}

// Grant is an approved operation in force. It exists only in the controller
// and, for egress and budget, in the gateway.
type Grant struct {
	ID        string    `json:"id"`
	Operation Operation `json:"operation"`
	Expires   time.Time `json:"expires"`
}

// Finding describes sensitive data without containing it.
type Finding struct {
	Category string `json:"category"` // e.g. aws_access_key, private_key, canary, high_entropy, pattern:<name>
	Location string `json:"location"` // surface plus offset or path; never the value
	Action   string `json:"action"`
}

// Usage accumulates for one agent. Token counts are read from provider
// responses; CostUSD is always an estimate derived from a price table.
type Usage struct {
	ModelRequests    int64   `json:"model_requests"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
	CostKnown        bool    `json:"cost_known"` // false if any model used had no price
	NetworkRequests  int64   `json:"network_requests"`
	BytesOut         int64   `json:"bytes_out"`
	BytesIn          int64   `json:"bytes_in"`
	Denied           int64   `json:"denied"`
}

func (u Usage) Tokens() int64 {
	return u.InputTokens + u.OutputTokens + u.CacheReadTokens + u.CacheWriteTokens
}

// Price is USD per million tokens.
type Price struct {
	Input      float64 `json:"input" yaml:"input"`
	Output     float64 `json:"output" yaml:"output"`
	CacheRead  float64 `json:"cache_read" yaml:"cache_read"`
	CacheWrite float64 `json:"cache_write" yaml:"cache_write"` // the dearest rate, so estimates err high

	// Above LongOver input tokens, the whole request costs these multiples.
	LongOver   int64   `json:"long_over,omitempty" yaml:"long_over"`
	LongInput  float64 `json:"long_input,omitempty" yaml:"long_input"`
	LongOutput float64 `json:"long_output,omitempty" yaml:"long_output"`
}
