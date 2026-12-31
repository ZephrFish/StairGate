// Command fakegateway speaks just enough of the gateway protocol to test the
// worker's lifecycle. It enforces nothing.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"stairgate/internal/api"
)

func main() {
	release, muted := make(chan struct{}), atomic.Bool{}
	ln, err := net.Listen("unix", api.SocketPath)
	if err != nil {
		panic(err)
	}
	if err := os.Chmod(api.SocketPath, 0o666); err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+api.ControlPrefix+"init", func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprintln(w, "release")
		for r.Context().Err() == nil {
			if !muted.Load() {
				fmt.Fprintln(w, ".")
				w.(http.Flusher).Flush()
			}
			time.Sleep(api.HeartbeatInterval)
		}
	})
	mux.HandleFunc("GET "+api.ControlPrefix+"policy", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"profile":"fake"}`)
	})
	mux.HandleFunc("POST "+api.ControlPrefix+"hook", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "from-gateway") })
	go http.Serve(ln, mux)

	json.NewEncoder(os.Stdout).Encode(api.Message{Type: api.MsgReady})
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 4<<20)
	for in.Scan() {
		var c api.Command
		if json.Unmarshal(in.Bytes(), &c) != nil {
			os.Exit(1)
		}
		switch c.Type {
		case api.CmdRelease:
			close(release)
		case api.CmdNetworkOff:
			muted.Store(true)
		}
	}
	os.Exit(1)
}
