package controller

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/workers"
)

// Phase is the lifecycle position of a session.
type Phase string

const (
	Queued    Phase = "queued"
	Preparing Phase = "preparing"
	Running   Phase = "running"
	Suspended Phase = "suspended"
	Waiting   Phase = "awaiting_approval" // suspended because an approval is pending
	Done      Phase = "done"
	Damaged   Phase = "damaged"
)

// Outcome of a finished session. Each has a CLI exit code.
type Outcome string

const (
	Succeeded        Outcome = "succeeded"
	TaskFailed       Outcome = "task_failed"
	ApprovalRequired Outcome = "approval_required"
	LimitReached     Outcome = "limit_reached"
	Terminated       Outcome = "terminated"
	EnforcementLost  Outcome = "enforcement_failure"
	Interrupted      Outcome = "interrupted" // the controller itself died
	SetupFailed      Outcome = "setup_failed"
)

// State is the controller's view of one session, for status commands.
// Evidence, not State, is the record of what happened.
type State struct {
	Session    string         `json:"session"`
	Workload   string         `json:"workload"`
	Agent      string         `json:"agent"`
	Runtime    string         `json:"runtime"`
	Repository string         `json:"repository"`
	Profile    string         `json:"profile"`
	Policy     string         `json:"policy"`
	Phase      Phase          `json:"phase"`
	Outcome    Outcome        `json:"outcome,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	Attempt    int            `json:"attempt"`
	Attempts   int            `json:"attempts"`
	Started    time.Time      `json:"started"`
	Deadline   time.Time      `json:"deadline"`
	Ended      time.Time      `json:"ended,omitzero"`
	Usage      api.Usage      `json:"usage"`
	Limits     api.Limits     `json:"limits"`
	Stats      *workers.Stats `json:"stats,omitempty"`
	NetworkOff bool           `json:"network_off,omitempty"`
	Violations int            `json:"violations"`
	Pending    []string       `json:"pending,omitempty"` // approval request IDs
	EngineHost string         `json:"engine_host"`
	VM         string         `json:"vm,omitempty"`
	Completion string         `json:"completion,omitempty"` // self-reported
	Blockers   []string       `json:"blockers,omitempty"`   // self-reported
	Checks     []CheckResult  `json:"checks,omitempty"`
	Changes    int            `json:"changes"`
	Base       string         `json:"base,omitempty"`  // snapshot digest
	Patch      string         `json:"patch,omitempty"` // patch digest
	Deferred   []string       `json:"deferred,omitempty"`
	Blocked    bool           `json:"blocked,omitempty"` // the patch holds sensitive data that policy blocks
	Kept       bool           `json:"kept,omitempty"`    // a workspace that could not be exported is still on the engine
	Live       bool           `json:"live"`              // computed on read

	// For an agent that continues from this one, within the same process.
	withheld       map[string]bool // paths this agent could not see
	heldCredential bool
}

type CheckResult struct {
	Argv []string `json:"argv"`
	Exit int      `json:"exit"`
}

var sessionRE = regexp.MustCompile(`^s-[0-9a-f]{20}$`)

// ValidSession guards every use of a session ID as a path component.
func ValidSession(id string) error {
	if !sessionRE.MatchString(id) {
		return fmt.Errorf("invalid session ID %q", id)
	}
	return nil
}

func (h *Home) statePath(id string) string { return h.path("run", id+".json") }
func (h *Home) sockPath(id string) string  { return h.path("run", id[:14]+".sock") } // short: macOS limits socket paths to 104 bytes

// lockSession marks a session live. The kernel drops the lock when the
// supervisor dies, however it dies.
func (h *Home) lockSession(id string) (*os.File, error) {
	f, err := os.OpenFile(h.path("run", id+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (h *Home) isLive(id string) bool {
	f, err := os.Open(h.path("run", id+".lock"))
	if err != nil {
		return false
	}
	defer f.Close()
	return syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil
}

// Session reads one session's state.
func (h *Home) Session(id string) (*State, error) {
	if err := ValidSession(id); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(h.statePath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no session %s", id)
	}
	if err != nil {
		return nil, err
	}
	var s State
	if json.Unmarshal(b, &s) != nil || s.Session != id {
		// Still listed, so that a damaged file cannot shield a session from kill.
		host, _ := h.EngineHost()
		s = State{Session: id, Phase: Damaged, EngineHost: host, Reason: "the state file is damaged"}
	}
	s.Live = s.Phase != Done && h.isLive(id)
	return &s, nil
}

// Sessions lists every known session, newest first.
func (h *Home) Sessions() ([]*State, error) {
	names, err := filepath.Glob(h.path("run", "s-*.json"))
	if err != nil {
		return nil, err
	}
	var out []*State
	for _, n := range names {
		s, err := h.Session(strings.TrimSuffix(filepath.Base(n), ".json"))
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out, nil
}

// acquireSlot waits until fewer than max sessions are active across every
// supervisor on this host, then calls claim while still holding the lock.
func (h *Home) acquireSlot(self string, max int, stop <-chan struct{}, claim func() error) error {
	for {
		ok, err := h.trySlot(self, max, claim)
		if ok || err != nil {
			return err
		}
		select {
		case <-stop:
			return errors.New("cancelled while queued")
		case <-time.After(time.Second):
		}
	}
}

func (h *Home) trySlot(self string, max int, claim func() error) (bool, error) {
	f, err := os.OpenFile(h.path("run", "slots.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return false, err
	}
	all, err := h.Sessions()
	if err != nil {
		return false, err
	}
	n := 0
	for _, s := range all {
		if s.Session != self && s.Live && s.Phase != Queued {
			n++
		}
	}
	if n >= max {
		return false, nil
	}
	return true, claim()
}
