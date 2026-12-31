package main

import (
	"io"
	"net"
	"sync"
	"time"
)

const maxConns = 1024

// serveProxy relays each loopback connection to the gateway socket. It does
// not interpret the bytes; the gateway decides.
func serveProxy(ln net.Listener) {
	slots := make(chan struct{}, maxConns)
	for {
		slots <- struct{}{}
		c, err := ln.Accept()
		if err != nil {
			<-slots
			time.Sleep(50 * time.Millisecond) // out of descriptors; the agent can cause that
			continue
		}
		go func() {
			defer func() { <-slots }()
			relay(c.(*net.TCPConn))
		}()
	}
}

func relay(local *net.TCPConn) {
	defer local.Close()
	up, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return
	}
	remote := up.(*net.UnixConn)
	defer remote.Close()
	var wg sync.WaitGroup
	wg.Go(func() {
		io.Copy(remote, local)
		remote.CloseWrite()
	})
	io.Copy(local, remote)
	// The gateway has finished with this connection, so nothing more can be
	// delivered in either direction.
	local.Close()
	wg.Wait()
}
