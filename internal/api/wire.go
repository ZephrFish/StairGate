package api

import (
	"encoding/json"
	"path"
	"strings"
	"time"
)

// Paths and addresses fixed by the worker and gateway images.
const (
	SocketDir    = "/run/stairgate"            // shared volume; read-only in the worker
	SocketPath   = SocketDir + "/gateway.sock" // the worker's only way out
	WorkerProxy  = "127.0.0.1:7070"            // loopback listener in the worker, forwards to SocketPath
	WorkspaceDir = "/workspace"                // same path in the worker and the keeper
	WorkerHome   = "/home/agent"               // tmpfs
	WorkerUID    = 10001
	GatewayUID   = 10002

	HeartbeatInterval = 2 * time.Second
	HeartbeatTimeout  = 15 * time.Second // no heartbeat for this long and the gateway shuts down
)

// Controller to gateway: one JSON object per line on the gateway's stdin.
// The first line must be CmdConfig. EOF on stdin is a loss of the controller
// and the gateway must close every connection and exit non-zero.
type Command struct {
	Type   string          `json:"type"`
	Config *GatewayConfig  `json:"config,omitempty"`
	Grant  *Grant          `json:"grant,omitempty"`
	ID     string          `json:"id,omitempty"`   // grant ID or message ID being answered
	Body   json.RawMessage `json:"body,omitempty"` // answer to a MsgRequest
	Status int             `json:"status,omitempty"`
}

const (
	CmdConfig      = "config"
	CmdRelease     = "release" // let the worker's init start the agent
	CmdHeartbeat   = "heartbeat"
	CmdNetworkOff  = "network_off" // cut every live connection and refuse new ones, model included
	CmdNetworkOn   = "network_on"
	CmdGrant       = "grant"
	CmdRevokeGrant = "revoke_grant" // also cuts live connections that relied on it
	CmdAnswer      = "answer"       // answers MsgRequest ID with Status and Body
	CmdRevokeCreds = "revoke_creds" // forget the provider credential and the worker token
)

type GatewayConfig struct {
	Policy      *Effective       `json:"policy"`
	Upstream    string           `json:"upstream"`     // model provider base URL, e.g. https://api.anthropic.com
	Credential  string           `json:"credential"`   // provider secret; memory only, never logged
	AuthScheme  string           `json:"auth_scheme"`  // x-api-key, bearer, oauth or chatgpt
	API         string           `json:"api"`          // request format: empty for Anthropic's, or APIOpenAI
	Account     string           `json:"account"`      // ChatGPT account the credential belongs to
	WorkerToken string           `json:"worker_token"` // per-agent token the worker presents instead of a real key
	Prices      map[string]Price `json:"prices"`       // keyed by model ID prefix; longest prefix wins
	Exact       []string         `json:"exact"`        // literal secrets to treat as DLP format hits
	// Laboratory only: the upstream may be plain HTTP or a private address.
	Laboratory bool `json:"laboratory,omitempty"`
}

// APIOpenAI selects the OpenAI Responses format. Upstream then includes the
// version, for example https://api.openai.com/v1.
const APIOpenAI = "openai"

// Gateway to controller: one JSON object per line on the gateway's stdout.
type Message struct {
	Type  string          `json:"type"`
	Event *Event          `json:"event,omitempty"` // Category, Action, Decision, Evidence set; the controller fills identity
	Usage *Usage          `json:"usage,omitempty"`
	ID    string          `json:"id,omitempty"`
	Path  string          `json:"path,omitempty"` // control API path for MsgRequest, e.g. "policy"
	Body  json.RawMessage `json:"body,omitempty"`
	Error string          `json:"error,omitempty"`
}

const (
	MsgReady   = "ready" // listening on SocketPath, config accepted
	MsgEvent   = "event"
	MsgUsage   = "usage"   // full running totals after each change
	MsgRequest = "request" // control API call from the agent, answer with CmdAnswer
	MsgHold    = "budget"  // a limit was reached; Error names it. The gateway already refuses further traffic
	MsgFatal   = "fatal"
)

// Agent-facing control API, served by the gateway on SocketPath and relayed to
// the controller. Everything received here is untrusted and has Source agent.
//
//	GET  /stairgate/v1/init        used by the worker's init only: streams "release\n" then
//	                                a "." line per heartbeat; the stream ending means terminate
//	GET  /stairgate/v1/policy      effective policy summary
//	GET  /stairgate/v1/status      usage, limits, deadline, network state, pending requests
//	POST /stairgate/v1/request     AgentRequest: ask for an operation to be approved
//	POST /stairgate/v1/completion  AgentReport
//	POST /stairgate/v1/blocker     AgentReport
//	POST /stairgate/v1/terminate   AgentReport: ask for this agent to be stopped
//	POST /stairgate/v1/hook        raw Claude Code hook input
const ControlPrefix = "/stairgate/v1/"

type AgentRequest struct {
	Op     string `json:"op"`
	Target string `json:"target"`
	Reason string `json:"reason"`
}

type AgentReport struct {
	Summary string   `json:"summary"`
	Items   []string `json:"items,omitempty"`
}

// InitConfig is passed to the worker's PID 1 as JSON in one environment variable, sent to the engine on stdin. It carries no
// secrets beyond the worker token already present in Env.
type InitConfig struct {
	Argv []string          `json:"argv"`
	Env  map[string]string `json:"env"` // the complete environment of the agent
	Dir  string            `json:"dir"`
	// Files are written by init under WorkerHome before the agent starts, mode
	// 0600, keyed by clean relative path. Used for decoy credentials and for
	// what an adapter needs in the agent's home.
	Files map[string]string `json:"files,omitempty"`
}

// Worker exit codes with a fixed meaning; anything else is the agent's own.
const (
	ExitGatewayLost  = 120
	ExitNeverStarted = 121
)

// EgressAllowed reports whether host:port is permitted by policy or by a live
// grant, and names the layer or grant that decided.
func EgressAllowed(p *Effective, grants []Grant, now time.Time, host string, port int) (ok, private bool, by string) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, g := range grants {
		if g.Operation.Op == OpEgress && now.Before(g.Expires) && g.Operation.Target == JoinHostPort(host, port) {
			return true, false, "grant:" + g.ID
		}
	}
	if len(p.Egress) == 0 {
		return false, false, "default-deny"
	}
	private = true
	for _, layer := range p.Egress {
		hit := false
		for _, r := range layer.Rules {
			if hostMatch(r.Host, host) && portMatch(r.Ports, port) {
				hit, private = true, private && r.AllowPrivate
				break
			}
		}
		if !hit {
			return false, false, layer.Layer
		}
	}
	return true, private, p.Egress[len(p.Egress)-1].Layer
}

// ModelAllowed reports whether every model layer permits the model ID.
func ModelAllowed(p *Effective, model string) bool {
	if len(p.Models) == 0 || model == "" {
		return false
	}
	for _, layer := range p.Models {
		hit := false
		for _, pat := range layer {
			if m, err := path.Match(pat, model); err == nil && m {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func hostMatch(pattern, host string) bool {
	pattern = strings.ToLower(pattern)
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		return strings.HasSuffix(host, "."+suffix)
	}
	return pattern == host
}

func portMatch(ports []int, port int) bool {
	if len(ports) == 0 {
		return port == 443
	}
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}
