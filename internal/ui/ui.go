// Package ui serves the local management interface. It listens on loopback
// only, needs a one-time token, and can only make things safer: stop, suspend,
// cut the network or deny. Approving needs a signing key and stays in the CLI.
package ui

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"stairgate/internal/api"
	"stairgate/internal/controller"
	"stairgate/internal/evidence"
)

//go:embed index.html
var page []byte

type server struct {
	h     *controller.Home
	host  string // the only Host header accepted, which defeats DNS rebinding
	token string
	by    string
}

// Serve runs until ctx ends. ready receives the address to open, which
// contains the token.
func Serve(ctx context.Context, h *controller.Home, port int, by string, ready func(url string)) error {
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		return err
	}
	s := &server{h: h, host: l.Addr().String(), token: api.NewID(""), by: by}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	defer context.AfterFunc(ctx, func() { srv.Close() })()
	ready("http://" + s.host + "/#" + s.token) // a fragment is never sent or logged
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *server) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	m.HandleFunc("GET /api/overview", s.auth(s.overview))
	m.HandleFunc("GET /api/session/{id}", s.auth(s.session))
	m.HandleFunc("POST /api/session/{id}/{op}", s.auth(s.control))
	m.HandleFunc("POST /api/request/{id}/deny", s.auth(s.deny))
	m.HandleFunc("POST /api/kill-all", s.auth(s.killAll))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if r.Host != s.host {
			http.Error(w, "unexpected host", http.StatusForbidden)
			return
		}
		m.ServeHTTP(w, r)
	})
}

// auth needs the token in a header, which another site cannot send without a
// CORS preflight that this server never answers.
func (s *server) auth(f func(*http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) != 1 {
			http.Error(w, `{"error":"open the address printed by stairgate ui"}`, http.StatusUnauthorized)
			return
		}
		v, err := f(r)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			v = map[string]string{"error": err.Error()}
		}
		json.NewEncoder(w).Encode(v)
	}
}

func (s *server) overview(*http.Request) (any, error) {
	ss, err := s.h.Sessions()
	if err != nil {
		return nil, err
	}
	st, err := s.h.Approvals()
	if err != nil {
		return nil, err
	}
	reqs, err := st.List()
	if err != nil {
		return nil, err
	}
	open := reqs[:0:0]
	for _, r := range reqs {
		if !r.Closed() {
			open = append(open, r)
		}
	}
	return map[string]any{"sessions": ss[:min(len(ss), 200)], "requests": open, "time": time.Now().UTC()}, nil
}

func (s *server) session(r *http.Request) (any, error) {
	id := r.PathValue("id")
	st, err := s.h.Session(id)
	if err != nil {
		return nil, err
	}
	dir := s.h.EvidenceDir(id)
	denied, err := evidence.Read(dir, evidence.Filter{Decision: api.Deny, Limit: 100})
	if err != nil {
		return nil, err
	}
	network, err := evidence.Read(dir, evidence.Filter{Category: "network", Source: api.SourceGateway, Limit: 100})
	if err != nil {
		return nil, err
	}
	recent, err := evidence.Read(dir, evidence.Filter{Limit: 40})
	if err != nil {
		return nil, err
	}
	v, err := s.h.VerifyEvidence(id)
	if err != nil {
		return nil, err
	}
	return map[string]any{"state": st, "denied": denied, "network": network, "recent": recent, "integrity": v}, nil
}

func (s *server) control(r *http.Request) (any, error) {
	id, op := r.PathValue("id"), r.PathValue("op")
	switch op {
	case "kill", "quarantine":
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
		defer cancel()
		return map[string]bool{"ok": true}, s.h.Kill(ctx, id, s.by, op == "quarantine")
	case "suspend", "resume", "network-off", "network-on":
		return map[string]bool{"ok": true}, s.h.Control(id, op, s.by, false)
	}
	return nil, errors.New("unknown operation")
}

func (s *server) deny(r *http.Request) (any, error) {
	st, err := s.h.Approvals()
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, st.Deny(r.PathValue("id"), s.by)
}

func (s *server) killAll(r *http.Request) (any, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Minute)
	defer cancel()
	return map[string]bool{"ok": true}, s.h.KillAll(ctx, s.by, false)
}
