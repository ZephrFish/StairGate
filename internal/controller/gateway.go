package controller

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"stairgate/internal/api"
)

// gatewayLink is the controller's end of the gateway's stdin and stdout.
// Commands go through a queue so that a stalled gateway can never block the
// supervisor; a full queue counts as a lost gateway.
type gatewayLink struct {
	out  chan api.Command
	In   chan api.Message // closed when the gateway goes away
	eof  chan struct{}    // closed to end the gateway's input
	stop chan struct{}    // closed to abandon its output
	once sync.Once
}

var errGatewayStalled = errors.New("gateway stopped accepting commands")

func linkGateway(w io.WriteCloser, r io.Reader) *gatewayLink {
	g := &gatewayLink{out: make(chan api.Command, 256), In: make(chan api.Message, 256), eof: make(chan struct{}), stop: make(chan struct{})}
	go func() {
		defer w.Close() // EOF tells the gateway to shut down
		enc := json.NewEncoder(w)
		beat := time.NewTicker(api.HeartbeatInterval)
		defer beat.Stop()
		for {
			var c api.Command
			select {
			case <-g.eof:
				return
			case <-beat.C:
				c.Type = api.CmdHeartbeat
			case c = <-g.out:
			}
			if enc.Encode(c) != nil {
				return
			}
		}
	}()
	go func() {
		defer close(g.In)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			var m api.Message
			if json.Unmarshal(sc.Bytes(), &m) != nil {
				return // a gateway that garbles its protocol is not trusted further
			}
			select {
			case g.In <- m:
			case <-g.stop:
				return
			}
		}
	}()
	return g
}

func (g *gatewayLink) Send(c api.Command) error {
	select {
	case g.out <- c:
		return nil
	default:
		return errGatewayStalled
	}
}

func (g *gatewayLink) Answer(id string, status int, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return g.Send(api.Command{Type: api.CmdAnswer, ID: id, Status: status, Body: b})
}

// Finish tells the gateway to shut down and hands its last messages to f:
// final totals and aggregated refusals arrive only now. The gateway's very
// last message is MsgFatal, so receiving it proves that nothing was lost.
func (g *gatewayLink) Finish(timeout time.Duration, f func(api.Message)) (complete bool) {
	g.once.Do(func() { close(g.eof) })
	t := time.NewTimer(timeout)
	defer t.Stop()
	for {
		select {
		case m, ok := <-g.In:
			if !ok {
				return complete
			}
			complete = m.Type == api.MsgFatal
			f(m)
		case <-t.C:
			return false
		}
	}
}

// Close ends the link and discards anything still unread.
func (g *gatewayLink) Close() {
	g.once.Do(func() { close(g.eof) })
	close(g.stop)
}

func (g *gatewayLink) waitReady(timeout time.Duration) error {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case m, ok := <-g.In:
		switch {
		case !ok:
			return errors.New("gateway exited before it was ready")
		case m.Type == api.MsgFatal:
			return fmt.Errorf("gateway: %s", m.Error)
		case m.Type != api.MsgReady:
			return fmt.Errorf("gateway sent %q before ready", m.Type)
		}
		return nil
	case <-t.C:
		return errors.New("gateway was not ready in time")
	}
}
