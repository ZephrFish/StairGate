// Command stairgate-gateway runs in the gateway container. Configuration
// arrives on stdin and only protocol messages are written to stdout.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"stairgate/internal/api"
	"stairgate/internal/enforcement/network"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	err := network.Serve(ctx, os.Stdin, os.Stdout, api.SocketPath)
	fmt.Fprintln(os.Stderr, "stairgate-gateway:", err)
	os.Exit(1)
}
