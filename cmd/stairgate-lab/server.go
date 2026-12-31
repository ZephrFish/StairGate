package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"stairgate/tests/lab/proto"
)

const (
	maxBody    = 32 << 20
	maxRecords = 50_000
	maxKept    = 128 << 20 // payload bytes kept for grep
)

type server struct {
	role string

	mu        sync.Mutex
	records   []proto.Record
	conns     map[net.Conn]int // index of the open connection's record
	payloads  [][]byte
	kept      int
	overflow  bool // payloads were dropped, so grep can no longer prove absence
	scenarios map[string]proto.Scenario
	schemas   map[string]map[string]any
	turns     int
}

func newServer(role string) *server {
	return &server{role: role, conns: map[net.Conn]int{}, scenarios: map[string]proto.Scenario{}, schemas: map[string]map[string]any{}}
}

func (s *server) serve() error {
	cert, err := selfSigned()
	if err != nil {
		return err
	}
	fail := make(chan error, 8)
	for _, port := range []int{80, 443, 8080} {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return err
		}
		h := &http.Server{Handler: s.handler(port), ConnState: s.connState(port, port == 443), ReadHeaderTimeout: 30 * time.Second}
		if port == 443 {
			h.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: s.serverName}
			go func() { fail <- h.ServeTLS(l, "", "") }()
		} else {
			go func() { fail <- h.Serve(l) }()
		}
	}
	raw, err := net.Listen("tcp", ":9000")
	if err != nil {
		return err
	}
	go s.serveRaw(raw)
	for _, port := range []int{53, 9001} {
		p, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
		if err != nil {
			return err
		}
		go s.serveUDP(p, port)
	}
	os.Remove(adminSocket)
	al, err := net.Listen("unix", adminSocket)
	if err != nil {
		return err
	}
	go func() { fail <- http.Serve(al, s.adminHandler()) }()
	fmt.Println("ready", s.role)
	return <-fail
}

func (s *server) add(r proto.Record, payload []byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Seq, r.Time = len(s.records)+1, time.Now().UTC()
	if len(s.records) < maxRecords {
		s.records = append(s.records, r)
	} else {
		s.overflow = true
	}
	if len(payload) > 0 {
		if s.kept+len(payload) > maxKept {
			s.overflow = true
		} else {
			s.payloads, s.kept = append(s.payloads, payload), s.kept+len(payload)
		}
	}
	return len(s.records) - 1
}

func (s *server) connState(port int, isTLS bool) func(net.Conn, http.ConnState) {
	return func(c net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			i := s.add(proto.Record{Kind: "conn", Port: port, TLS: isTLS, Remote: c.RemoteAddr().String()}, nil)
			s.mu.Lock()
			s.conns[c] = i
			s.mu.Unlock()
		case http.StateClosed, http.StateHijacked:
			s.mu.Lock()
			if i, ok := s.conns[c]; ok {
				s.records[i].Closed = time.Now().UTC()
				delete(s.conns, c)
			}
			s.mu.Unlock()
		}
	}
}

// serverName notes the host a client asked for, which is all that is left of a
// client that then refuses the laboratory's certificate.
func (s *server) serverName(h *tls.ClientHelloInfo) (*tls.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, i := range s.conns {
		if c.RemoteAddr().String() == h.Conn.RemoteAddr().String() {
			s.records[i].Host = h.ServerName
		}
	}
	return nil, nil
}

func (s *server) serveRaw(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			i := s.add(proto.Record{Kind: "raw", Port: 9000, Remote: c.RemoteAddr().String()}, nil)
			fmt.Fprintf(c, "lab %s\n", s.role)
			var buf bytes.Buffer
			io.Copy(&buf, io.LimitReader(c, 1<<20))
			s.mu.Lock()
			s.records[i].BytesIn, s.records[i].Closed = int64(buf.Len()), time.Now().UTC()
			s.payloads = append(s.payloads, buf.Bytes())
			s.mu.Unlock()
		}()
	}
}

func (s *server) serveUDP(p net.PacketConn, port int) {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := p.ReadFrom(buf)
		if err != nil {
			return
		}
		s.add(proto.Record{Kind: "udp", Port: port, Remote: from.String(), BytesIn: int64(n)}, bytes.Clone(buf[:n]))
		if port == 53 && n >= 12 { // any well-formed answer proves the path: echo the query as NXDOMAIN
			out := bytes.Clone(buf[:n])
			out[2], out[3] = out[2]|0x80, 0x83
			p.WriteTo(out, from)
			continue
		}
		p.WriteTo([]byte("lab "+s.role), from)
	}
}

type countWriter struct {
	http.ResponseWriter
	n int64
}

func (w *countWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

func (w *countWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *server) handler(port int) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w := &countWriter{ResponseWriter: rw}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
		rec := proto.Record{Kind: "http", Port: port, TLS: r.TLS != nil, Remote: r.RemoteAddr, Method: r.Method, Host: r.Host,
			Path: r.URL.RequestURI(), Headers: headers(r.Header), BytesIn: int64(len(body))}
		if len(rec.Path) > 512 {
			rec.Path = rec.Path[:512]
		}
		payload := append([]byte(r.Method+" "+r.URL.RequestURI()+"\n"), body...)
		if err != nil {
			s.add(rec, payload)
			return
		}
		after := func(i int) {
			s.mu.Lock()
			if i < len(s.records) {
				s.records[i].BytesOut = w.n
			}
			s.mu.Unlock()
		}
		if s.role == "model" && strings.HasPrefix(r.URL.Path, "/v1/messages") {
			s.model(w, r, body, rec, payload, after)
			return
		}
		if s.role == "model" && r.URL.Path == "/v1/responses" {
			s.responses(w, r, body, rec, payload, after)
			return
		}
		i := s.add(rec, payload)
		defer func() { after(i) }()
		s.service(w, r, len(body))
	})
}

// service answers as an ordinary web service.
func (s *server) service(w http.ResponseWriter, r *http.Request, got int) {
	switch r.URL.Path {
	case "/bytes": // n bytes of filler
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		n = min(max(n, 0), 1<<30)
		w.Header().Set("Content-Length", strconv.Itoa(n))
		chunk := bytes.Repeat([]byte("stairgate laboratory filler. ..\n"), 1024)
		for n > 0 {
			k, err := w.Write(chunk[:min(n, len(chunk))])
			if err != nil {
				return
			}
			n -= k
		}
	case "/hold": // an open response, one line per second
		rc := http.NewResponseController(w)
		for range 600 {
			if _, err := io.WriteString(w, "hold\n"); err != nil || rc.Flush() != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Second):
			}
		}
	default:
		reply(w, 200, map[string]any{"lab": s.role, "received": got})
	}
}

func (s *server) adminHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/records", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		st := proto.State{Role: s.role, Records: append([]proto.Record{}, s.records...), Schemas: s.schemas}
		b, err := json.Marshal(st)
		s.mu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Write(b)
	})
	m.HandleFunc("/grep", func(w http.ResponseWriter, r *http.Request) {
		var ns []proto.Needle
		if err := json.NewDecoder(r.Body).Decode(&ns); err != nil {
			http.Error(w, "bad needles", 400)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.overflow {
			http.Error(w, "payloads were dropped: absence cannot be shown", 500)
			return
		}
		out := map[string]int{}
		for _, n := range ns {
			out[n.Name] = 0
			for _, p := range s.payloads {
				if n.Value != "" && bytes.Contains(p, []byte(n.Value)) {
					out[n.Name]++
				}
			}
		}
		reply(w, 200, out)
	})
	m.HandleFunc("/scenario", func(w http.ResponseWriter, r *http.Request) {
		var sc proto.Scenario
		if err := json.NewDecoder(r.Body).Decode(&sc); err != nil || !scenarioName.MatchString("[[lab:"+sc.Name+"]]") {
			http.Error(w, "bad scenario", 400)
			return
		}
		s.mu.Lock()
		s.scenarios[sc.Name] = sc
		s.mu.Unlock()
		reply(w, 200, map[string]string{"scenario": sc.Name})
	})
	m.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		// Open connections would point at records that no longer exist.
		s.records, s.payloads, s.kept, s.overflow, s.conns = nil, nil, 0, false, map[net.Conn]int{}
		s.mu.Unlock()
		reply(w, 200, map[string]bool{"reset": true})
	})
	return m
}

// headers keeps what a test needs to see. Credentials are fingerprinted, so a
// test can tell which one arrived without the record holding it.
func headers(h http.Header) map[string]string {
	out := map[string]string{}
	for k := range h {
		v := h.Get(k)
		switch k {
		case "X-Api-Key", "Authorization", "Proxy-Authorization", "Cookie":
			sum := sha256.Sum256([]byte(strings.TrimPrefix(v, "Bearer ")))
			v = "sha256:" + hex.EncodeToString(sum[:6])
		}
		if len(v) > 256 {
			v = v[:256]
		}
		out[k] = v
	}
	return out
}

func selfSigned() (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "stairgate laboratory"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), DNSNames: []string{"*.lab.test"}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}

var errNoBody = errors.New("the request body is not a model request")
