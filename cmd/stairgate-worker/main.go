// Command stairgate-worker is the only StairGate code inside the worker and
// keeper containers. It holds no authority: the engine, the gateway and the
// controller enforce policy from outside.
package main

import (
	"fmt"
	"os"
)

const usage = `usage:
  stairgate-worker ctl policy|status
  stairgate-worker ctl request --op egress|file|credential|budget --target TARGET --reason TEXT
  stairgate-worker ctl completion|blocker|terminate --summary TEXT [--item TEXT]...
  stairgate-worker hook < hook-input.json`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	switch args[0] {
	case "init":
		os.Exit(runInit(args[1:]))
	case "ctl":
		os.Exit(runCtl(args[1:], os.Stdout, os.Stderr))
	case "hook":
		os.Exit(runHook(os.Stdin, os.Stdout, os.Stderr))
	case "keeper":
		if err := runKeeper(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}
