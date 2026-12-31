package network

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"stairgate/internal/api"
)

const (
	maxControlBody = 256 << 10
	maxPending     = 64
)

// controlPaths maps each call to its method and calls allowed per minute.
// Hooks fire twice per tool call, everything else is occasional.
var controlPaths = map[string]struct {
	method string
	limit  int
}{
	"policy":     {http.MethodGet, 60},
	"status":     {http.MethodGet, 120},
	"request":    {http.MethodPost, 30},
	"completion": {http.MethodPost, 30},
	"blocker":    {http.MethodPost, 30},
	"terminate":  {http.MethodPost, 30},
	"hook":       {http.MethodPost, 1200},
}

// window counts use within one minute.
type window struct {
	start time.Time
	calls int
	bytes int64
}

func (g *gateway) windowLocked(name string) *window {
	q := g.quota[name]
	if now := time.Now(); q == nil || now.Sub(q.start) >= time.Minute {
		q = &window{start: now}
		g.quota[name] = q
	}
	return q
}

func (g *gateway) control(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, api.ControlPrefix)
	if name == "init" && r.Method == http.MethodGet {
		g.initStream(w, r)
		return
	}
	fail := func(status int, reason string) {
		g.deny(denial{category: "agent", action: "control_api", reason: reason}, nil)
		refuse(w, status, strings.ReplaceAll(reason, "_", " "))
	}
	call, ok := controlPaths[name]
	if !ok {
		fail(http.StatusNotFound, "unknown_call")
		return
	}
	if r.Method != call.method {
		fail(http.StatusMethodNotAllowed, "wrong_method")
		return
	}

	id := api.NewID("req_")
	answer := make(chan api.Command, 1)
	g.mu.Lock()
	q := g.windowLocked(name)
	q.calls++
	allowed := q.calls <= call.limit
	g.mu.Unlock()
	if !allowed {
		w.Header().Set("Retry-After", "60")
		fail(http.StatusTooManyRequests, "rate_limited")
		return
	}

	var body json.RawMessage
	if call.method == http.MethodPost {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxControlBody))
		if err != nil {
			fail(http.StatusRequestEntityTooLarge, "body_too_large")
			return
		}
		if !json.Valid(data) {
			fail(http.StatusBadRequest, "invalid_json")
			return
		}
		body = data
	}

	g.mu.Lock()
	busy := len(g.pending) >= maxPending
	if !busy {
		g.pending[id] = answer
	}
	g.mu.Unlock()
	if busy {
		fail(http.StatusServiceUnavailable, "too_many_pending_calls")
		return
	}
	defer func() {
		g.mu.Lock()
		delete(g.pending, id)
		g.mu.Unlock()
	}()
	g.box.post(api.Message{Type: api.MsgRequest, ID: id, Path: name, Body: body})

	timeout := time.NewTimer(g.opt.answer)
	defer timeout.Stop()
	select {
	case c := <-answer:
		if c.Status < 200 || c.Status > 599 {
			c.Status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(c.Status)
		w.Write(c.Body)
	case <-timeout.C:
		fail(http.StatusGatewayTimeout, "controller_did_not_answer")
	case <-r.Context().Done():
	}
}

// initStream releases the worker's init and keeps it alive. A frozen worker
// stops reading and blocks only this goroutine: beats that pass meanwhile
// coalesce, and there is deliberately no write deadline.
func (g *gateway) initStream(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil {
		return
	}
	announced := false
	for {
		g.mu.Lock()
		beat, released, closed := g.beat, g.released, g.closed
		g.mu.Unlock()
		if closed {
			panic(http.ErrAbortHandler)
		}
		if released && !announced {
			announced = true
			if _, err := io.WriteString(w, "release\n"); err != nil || rc.Flush() != nil {
				return
			}
			continue
		}
		select {
		case <-beat:
		case <-r.Context().Done():
			return
		}
		if announced {
			if _, err := io.WriteString(w, ".\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}
