// Package images holds the container build inputs. The Linux binaries are
// placed in bin/ by `make build`; without them the package still compiles.
package images

import (
	"embed"
	"errors"
)

//go:embed all:bin
var bin embed.FS

//go:embed base.Dockerfile
var Base []byte

//go:embed gateway.Dockerfile
var Gateway []byte

// WorkerTail follows the runtime's own instructions, so they cannot replace
// the binary, the user or the entry point.
//
//go:embed worker-tail.Dockerfile
var WorkerTail []byte

var ErrNotBuilt = errors.New("this build of stairgate contains no Linux binaries; run `make build` and use dist/stairgate")

// Binary returns a static Linux binary for a Go architecture name.
func Binary(arch, name string) ([]byte, error) {
	b, err := bin.ReadFile("bin/linux-" + arch + "/" + name)
	if err != nil {
		return nil, ErrNotBuilt
	}
	return b, nil
}
