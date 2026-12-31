package network

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
)

const maxHeader = 64 << 10

var errHeader = errors.New("refused request header")

// checkedListener vets the header block of every connection before net/http
// parses it, because net/http silently repairs ambiguous framing.
type checkedListener struct {
	net.Listener
	g    *gateway
	live atomic.Int64
}

func (l *checkedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.live.Add(1) > maxConns {
			l.live.Add(-1)
			c.Close()
			l.g.deny(denial{category: "network", action: "accept", reason: "too_many_connections"}, nil)
			continue
		}
		return &checkedConn{Conn: c, l: l}, nil
	}
}

type checkedConn struct {
	net.Conn
	l      *checkedListener
	closed atomic.Bool
	vetted bool
	buf    []byte // vetted bytes not yet read
	err    error
}

func (c *checkedConn) Close() error {
	if !c.closed.Swap(true) {
		c.l.live.Add(-1)
	}
	return c.Conn.Close()
}

func (c *checkedConn) CloseWrite() error {
	if u, ok := c.Conn.(*net.UnixConn); ok {
		return u.CloseWrite()
	}
	return nil
}

func (c *checkedConn) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	if !c.vetted {
		if c.err = c.vet(); c.err != nil {
			return 0, c.err
		}
		c.vetted = true
	}
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		if c.buf = c.buf[n:]; len(c.buf) == 0 {
			c.buf = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *checkedConn) vet() error {
	buf := make([]byte, 0, 4096)
	for {
		if len(buf) == cap(buf) {
			buf = append(buf, 0)[:len(buf)]
		}
		n, err := c.Conn.Read(buf[len(buf):cap(buf)])
		from := max(0, len(buf)-3)
		buf = buf[:len(buf)+n]
		if i := bytes.Index(buf[from:], []byte("\r\n\r\n")); i >= 0 {
			if !framingOK(buf[:from+i+2]) {
				return c.refuse("400 Bad Request", "ambiguous_framing")
			}
			c.buf = buf
			return nil
		}
		if len(buf) > maxHeader {
			return c.refuse("431 Request Header Fields Too Large", "header_too_large")
		}
		if bareLF(buf[from:]) {
			return c.refuse("400 Bad Request", "ambiguous_framing")
		}
		if err != nil {
			return err
		}
	}
}

func (c *checkedConn) refuse(status, reason string) error {
	io.WriteString(c.Conn, "HTTP/1.1 "+status+"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	c.l.g.deny(denial{category: "network", action: "request", reason: reason}, nil)
	return errHeader
}

func bareLF(b []byte) bool {
	for i, c := range b {
		if c == '\n' && i > 0 && b[i-1] != '\r' {
			return true
		}
	}
	return false
}

// framingOK rejects every header block that two parsers could frame
// differently. head ends with the CRLF of its last line.
func framingOK(head []byte) bool {
	if bareLF(head) || head[0] == '\n' {
		return false
	}
	lines := strings.Split(string(head[:len(head)-2]), "\r\n")
	var lengths, encodings int
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t\r") || strings.ContainsAny(value, "\r\x00") {
			return false // includes folded lines
		}
		switch strings.ToLower(name) {
		case "content-length":
			lengths++
		case "transfer-encoding":
			encodings++
			if !strings.EqualFold(strings.Trim(value, " \t"), "chunked") {
				return false
			}
		}
	}
	return lengths+encodings <= 1 && (encodings == 0 || strings.HasSuffix(lines[0], " HTTP/1.1"))
}

// meteredConn charges upstream traffic to the network budget as it moves.
type meteredConn struct {
	net.Conn
	f *flow
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if e := c.f.spend(false, n); e != nil {
			return 0, e
		}
	}
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	if e := c.f.spend(true, len(p)); e != nil {
		return 0, e
	}
	return c.Conn.Write(p)
}
