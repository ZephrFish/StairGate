//go:build !linux

package main

import (
	"fmt"
	"os"
)

func runInit([]string) int {
	fmt.Fprintln(os.Stderr, "stairgate-worker init runs only in a Linux container")
	return 2
}
