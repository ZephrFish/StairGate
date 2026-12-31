// Package observability watches a worker container from outside with bpftrace
// and parses what it reports. SECURITY.md lists what it cannot see.
package observability

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"

	_ "embed"
)

// Image is the repository name for images built from Dockerfile.
const Image = "stairgate/observer"

var (
	//go:embed Dockerfile
	dockerfile string
	//go:embed observer.bt
	program []byte
	//go:embed observe.sh
	entrypoint []byte
)

// Dockerfile returns a self-contained Dockerfile: it needs no build context and
// no BuildKit, so it can be piped to `docker build -`.
func Dockerfile() []byte {
	return []byte(strings.NewReplacer(
		"@PROGRAM@", base64.StdEncoding.EncodeToString(program),
		"@ENTRYPOINT@", base64.StdEncoding.EncodeToString(entrypoint),
	).Replace(dockerfile))
}

// RunArgs returns the arguments that follow `docker run`. image is a tag built
// from Dockerfile. containerID must be the full ID of a running container; the
// entrypoint refuses anything else.
//
// CAP_BPF and CAP_PERFMON are all that loading and attaching needs on the
// kernels tested. The host PID and cgroup namespaces are for reading: they make
// PIDs and the worker's cgroup directory visible.
func RunArgs(image, containerID string) []string {
	return []string{
		"--rm",
		"--pull", "never",
		"--network", "none",
		"--log-driver", "none",
		"--pid", "host",
		"--cgroupns", "host",
		"--read-only",
		"--cap-drop", "ALL",
		"--cap-add", "BPF",
		"--cap-add", "PERFMON",
		"--security-opt", "no-new-privileges",
		"--ulimit", "memlock=-1:-1",
		"--memory", "1g",
		"--pids-limit", "64",
		"--mount", "type=bind,src=/sys/kernel/tracing,dst=/sys/kernel/tracing,readonly",
		image, containerID,
	}
}

// Observation is one thing the worker did. PIDs are those of the VM, not of the
// container. Strings are raw bytes chosen by the worker: they may hold control
// characters and invalid UTF-8.
//
//	attached  every probe is live
//	exec      Path is the file executed; arguments are deliberately not captured
//	fork      PID is the new process, PPID its parent, Comm the caller
//	exit      Ret is the exit status, or 128 plus the signal, which is in Flags
//	open      Path, open flags in Flags; Ret is 0 or a negative Linux errno. Path is
//	          absolute with links resolved on success, as given on failure
//	unlink    Path as given, files and directories; Ret as for open
//	rename    Path to Dest, as given; Ret as for open
//	connect   Dest is host:port, unix:<path>, unix:@<abstract name> or
//	          family:<number>; Ret as for open
//	lost      Lost kernel events were dropped before they could be read
type Observation struct {
	Kind      string
	PID, PPID int
	Comm      string
	Path      string
	Dest      string
	Flags     int
	Ret       int
	Lost      int64
	Truncated bool // Path or Dest is incomplete, or could not be read
}

const (
	// MaxLine is longer than any line the observer prints.
	MaxLine = 64 << 10
	// A string this long filled the kernel-side buffer (max_strlen less NUL).
	maxPath = 1023
	commLen = 16
	fromLen = 1000 // old name of a rename, see observer.bt

	attachedLine = "__BPFTRACE_NOTIFY_PROBES_ATTACHED"
)

var errMalformed = errors.New("observability: malformed observer line")

// Parse decodes one line of observer output, without its newline. It returns
// nil, nil for lines that carry no observation. An error means that something
// was observed but could not be understood, and should be counted as lost. It
// never quotes the line.
func Parse(line []byte) (*Observation, error) {
	switch {
	case len(line) == 0:
		return nil, nil
	case string(line) == attachedLine:
		return &Observation{Kind: "attached"}, nil
	case len(line) > MaxLine:
		return nil, errMalformed
	}
	var msg struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(widen(line), &msg) != nil {
		return nil, errMalformed
	}
	switch msg.Type {
	case "printf":
		var wide string
		if json.Unmarshal(msg.Data, &wide) != nil {
			return nil, errMalformed
		}
		data, ok := narrow(wide)
		if !ok {
			return nil, errMalformed
		}
		return parseRecord(data)
	case "lost_events":
		var d struct {
			Events int64 `json:"events"`
		}
		if json.Unmarshal(msg.Data, &d) != nil || d.Events <= 0 {
			return nil, errMalformed
		}
		return &Observation{Kind: "lost", Lost: d.Events}, nil
	case "attached_probes", "map", "helper_error":
		// attached_probes is printed before attaching. The maps are scratch
		// space, dumped at exit. A helper error is a name that was too long,
		// which its own record shows as truncated.
		return nil, nil
	}
	return nil, errMalformed
}

// widen maps every byte to the code point of the same value. bpftrace escapes
// what JSON requires but copies other bytes verbatim, and encoding/json would
// replace invalid UTF-8.
func widen(b []byte) []byte {
	out := make([]byte, 0, len(b)+8)
	for _, c := range b {
		if c < 0x80 {
			out = append(out, c)
		} else {
			out = append(out, 0xc0|c>>6, 0x80|c&0x3f)
		}
	}
	return out
}

// narrow undoes widen.
func narrow(s string) (string, bool) {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 0xff {
			return "", false
		}
		out = append(out, byte(r))
	}
	return string(out), true
}

// parseRecord reads "<kind> <pid> <ppid> <a> <b> <comm> <string>\n". Only the
// last field can contain a separator.
func parseRecord(s string) (*Observation, error) {
	s, ok := strings.CutSuffix(s, "\n")
	if !ok {
		return nil, errMalformed
	}
	kind, s, _ := strings.Cut(s, " ")
	var n [4]int
	for i := range n {
		var field string
		if field, s, ok = strings.Cut(s, " "); !ok {
			return nil, errMalformed
		}
		v, err := strconv.ParseInt(field, 10, 32)
		if err != nil {
			return nil, errMalformed
		}
		n[i] = int(v)
	}
	comm, s, ok := cutHex(s, commLen)
	if !ok || n[0] <= 0 || n[1] < 0 {
		return nil, errMalformed
	}
	comm, _, _ = strings.Cut(comm, "\x00")
	o := &Observation{Kind: kind, PID: n[0], PPID: n[1], Comm: comm, Ret: n[3]}
	incomplete := s == "" || len(s) >= maxPath

	switch kind {
	case "exec":
		o.Path, o.Truncated = s, incomplete
	case "open":
		o.Path, o.Truncated, o.Flags = s, incomplete, n[2]
	case "unlink":
		o.Path, o.Truncated = s, incomplete
	case "rename":
		from, to, ok := cutHex(s, fromLen)
		if !ok {
			return nil, errMalformed
		}
		path, _, ended := strings.Cut(from, "\x00")
		o.Path, o.Dest, o.Flags = path, to, n[2]
		o.Truncated = !ended || path == "" || to == "" || len(to) >= maxPath
	case "fork", "exit":
		if s != "" {
			return nil, errMalformed
		}
		if kind == "exit" && n[2] != 0 {
			o.Flags, o.Ret = n[2], 128+n[2]
		}
	case "inet":
		if n[2] < 0 || n[2] > 0xffff || net.ParseIP(s) == nil {
			return nil, errMalformed
		}
		o.Kind, o.Dest = "connect", net.JoinHostPort(s, strconv.Itoa(n[2]))
	case "unix":
		o.Kind, o.Dest = "connect", "unix:"+s
	case "abstract":
		o.Kind, o.Dest = "connect", "unix:@"+s
	case "connect":
		if s != "" {
			return nil, errMalformed
		}
		o.Dest = "family:" + strconv.Itoa(n[2])
	default:
		return nil, errMalformed
	}
	return o, nil
}

// cutHex takes n bytes written as "xx xx xx" and the space after them.
func cutHex(s string, n int) (val, rest string, ok bool) {
	size := 3 * n
	if len(s) < size || s[size-1] != ' ' {
		return "", "", false
	}
	b := make([]byte, n)
	for i := range b {
		if _, err := hex.Decode(b[i:i+1], []byte(s[3*i:3*i+2])); err != nil || s[3*i+2] != ' ' {
			return "", "", false
		}
	}
	return string(b), s[size:], true
}
