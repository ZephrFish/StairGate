package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"stairgate/internal/api"
	"stairgate/internal/enforcement/filesystem/archive"
)

const maxSkipped = 1000

func runKeeper(args []string) error {
	if len(args) == 0 {
		return errors.New("keeper: hold, import, export, managed or usage")
	}
	dir := api.WorkspaceDir
	if len(args) > 1 {
		dir = args[1]
	}
	switch args[0] {
	case "hold":
		hold()
		return nil
	case "import":
		return importWorkspace(dir, os.Stdin)
	case "export":
		return exportWorkspace(dir, os.Stdout, os.Stderr)
	case "managed":
		return installManaged(dir, os.Stdin)
	case "usage":
		u, err := usageOf(dir)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(u)
	}
	return fmt.Errorf("keeper: unknown command %.40q", args[0])
}

// hold keeps the volumes mounted. As PID 1 it also reaps orphans of `exec`.
func hold() {
	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGCHLD)
	for s := range sigs {
		if s != syscall.SIGCHLD {
			return
		}
		for {
			if pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil); err != nil || pid <= 0 {
				break
			}
		}
	}
}

type diskUsage struct {
	Used     int64 `json:"used"`
	Capacity int64 `json:"capacity"`
	Free     int64 `json:"free"`
}

func usageOf(dir string) (*diskUsage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return nil, fmt.Errorf("statfs: %w", err)
	}
	b := int64(st.Bsize)
	return &diskUsage{Used: int64(st.Blocks-st.Bfree) * b, Capacity: int64(st.Blocks) * b, Free: int64(st.Bavail) * b}, nil
}

// importWorkspace fills an empty workspace and records one baseline commit.
// It refuses a used workspace, so git never runs on state an agent has touched.
func importWorkspace(dir string, r io.Reader) error {
	u, err := usageOf(dir)
	if err != nil {
		return err
	}
	if err := archive.Extract(r, dir, u.Capacity); err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(r, maxBody)) // tar padding
	const name, email = "StairGate Baseline", "baseline@stairgate.invalid"
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + email,
		"GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + email,
	}
	for _, args := range [][]string{
		{"init", "-q", "--template=", "--initial-branch=main"},
		// The agent's own commits need an identity that is not the user's.
		{"config", "user.name", "StairGate Agent"},
		{"config", "user.email", "agent@stairgate.invalid"},
		{"add", "--all", "--force", "."},
		{"commit", "-q", "--allow-empty", "--no-verify", "--no-gpg-sign", "-m", "StairGate baseline"},
	} {
		cmd := exec.Command("git", append([]string{
			"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
			"-c", "core.compression=1", "-c", "core.safecrlf=false", "-c", "core.autocrlf=false", "-c", "advice.addEmbeddedRepo=false",
		}, args...)...)
		cmd.Dir, cmd.Env = dir, env
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("baseline: git %s: %w: %.300s", args[0], err, out)
		}
	}
	return nil
}

func exportWorkspace(dir string, w, errw io.Writer) error {
	u, err := usageOf(dir)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 256<<10)
	skipped, err := archive.Write(dir, bw, u.Capacity)
	if err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if len(skipped) > maxSkipped {
		skipped = skipped[:maxSkipped]
	}
	return json.NewEncoder(errw).Encode(map[string][]string{"skipped": skipped})
}

// installManaged runs as root in a short-lived container. Nothing it writes is
// writable afterwards, by anyone.
func installManaged(dir string, r io.Reader) error {
	if err := archive.Extract(r, dir, 16<<20); err != nil {
		return err
	}
	var dirs []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		return os.Chmod(p, fi.Mode().Perm()&0o555)
	})
	for i := len(dirs) - 1; i >= 0 && err == nil; i-- {
		err = os.Chmod(dirs[i], 0o555)
	}
	return err
}
