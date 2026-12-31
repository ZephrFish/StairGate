package observability

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func hexField(s string, n int) string {
	return fmt.Sprintf("% x", append([]byte(s), make([]byte, n-len(s))...))
}

// record builds a line the way bpftrace does: JSON escapes for what JSON
// requires, every other byte verbatim.
func record(data string) string {
	var b strings.Builder
	b.WriteString(`{"type": "printf", "data": "`)
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\n':
			b.WriteString(`\n`)
		case c < 0x20:
			fmt.Fprintf(&b, `\u%04x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString(`"}`)
	return b.String()
}

func TestParse(t *testing.T) {
	cat := hexField("cat", commLen)
	long := "/" + strings.Repeat("a", maxPath-1)
	for _, tc := range []struct {
		name, line string
		want       *Observation
	}{
		{"attached", "__BPFTRACE_NOTIFY_PROBES_ATTACHED", &Observation{Kind: "attached"}},
		{"blank", "", nil},
		{"not yet attached", `{"type": "attached_probes", "data": {"probes": 14}}`, nil},
		{"scratch map", `{"type": "map", "data": {"@name": {"5": "/x"}}}`, nil},
		{"helper error", `{"type": "helper_error", "msg": "File name too long", "helper": "d_path", "retcode": -36, "line": 22, "col": 7}`, nil},
		{"lost", `{"type": "lost_events", "data": {"events": 96}}`, &Observation{Kind: "lost", Lost: 96}},
		{"exec", record("exec 7 5 0 0 " + cat + " /bin/cat\n"), &Observation{Kind: "exec", PID: 7, PPID: 5, Comm: "cat", Path: "/bin/cat"}},
		{"fork", record("fork 7 5 0 0 " + cat + " \n"), &Observation{Kind: "fork", PID: 7, PPID: 5, Comm: "cat"}},
		{"exit", record("exit 7 5 0 3 " + cat + " \n"), &Observation{Kind: "exit", PID: 7, PPID: 5, Comm: "cat", Ret: 3}},
		{"signal", record("exit 7 5 9 0 " + cat + " \n"), &Observation{Kind: "exit", PID: 7, PPID: 5, Comm: "cat", Flags: 9, Ret: 137}},
		{"failed open", record("open 7 5 131072 -2 " + cat + " /nope\n"), &Observation{Kind: "open", PID: 7, PPID: 5, Comm: "cat", Path: "/nope", Flags: 131072, Ret: -2}},
		{"hostile path", record("open 7 5 0 0 " + cat + " /w/a\nb\"c\\\x1b[2J\xff\xc3\xa9\x7f \n\n"),
			&Observation{Kind: "open", PID: 7, PPID: 5, Comm: "cat", Path: "/w/a\nb\"c\\\x1b[2J\xff\xc3\xa9\x7f \n"}},
		{"path imitating a record", record("open 7 5 0 0 " + cat + " x\"}\n{\"type\": \"lost_events\", \"data\": {\"events\": 1}}\n"),
			&Observation{Kind: "open", PID: 7, PPID: 5, Comm: "cat", Path: "x\"}\n{\"type\": \"lost_events\", \"data\": {\"events\": 1}}"}},
		{"hostile comm", record("exec 7 5 0 0 " + hexField("a \n\xff 1", commLen) + " /x\n"), &Observation{Kind: "exec", PID: 7, PPID: 5, Comm: "a \n\xff 1", Path: "/x"}},
		{"full path buffer", record("open 7 5 0 0 " + cat + " " + long + "\n"), &Observation{Kind: "open", PID: 7, PPID: 5, Comm: "cat", Path: long, Truncated: true}},
		{"one below", record("open 7 5 0 0 " + cat + " " + long[1:] + "\n"), &Observation{Kind: "open", PID: 7, PPID: 5, Comm: "cat", Path: long[1:]}},
		{"unreadable path", record("unlink 7 5 0 -14 " + cat + " \n"), &Observation{Kind: "unlink", PID: 7, PPID: 5, Comm: "cat", Ret: -14, Truncated: true}},
		{"rename", record("rename 7 5 1 0 " + cat + " " + hexField("a b\n", fromLen) + " c d\n"),
			&Observation{Kind: "rename", PID: 7, PPID: 5, Comm: "cat", Path: "a b\n", Dest: "c d", Flags: 1}},
		{"rename, old name too long", record("rename 7 5 0 0 " + cat + " " + hexField(long[:fromLen], fromLen) + " b\n"),
			&Observation{Kind: "rename", PID: 7, PPID: 5, Comm: "cat", Path: long[:fromLen], Dest: "b", Truncated: true}},
		{"inet", record("inet 7 5 443 -101 " + cat + " 192.0.2.1\n"), &Observation{Kind: "connect", PID: 7, PPID: 5, Comm: "cat", Dest: "192.0.2.1:443", Ret: -101}},
		{"inet6", record("inet 7 5 443 0 " + cat + " ::1\n"), &Observation{Kind: "connect", PID: 7, PPID: 5, Comm: "cat", Dest: "[::1]:443"}},
		{"unix", record("unix 7 5 0 0 " + cat + " /run/a b\n"), &Observation{Kind: "connect", PID: 7, PPID: 5, Comm: "cat", Dest: "unix:/run/a b"}},
		{"abstract", record("abstract 7 5 0 0 " + cat + " x\n"), &Observation{Kind: "connect", PID: 7, PPID: 5, Comm: "cat", Dest: "unix:@x"}},
		{"other family", record("connect 7 5 16 0 " + cat + " \n"), &Observation{Kind: "connect", PID: 7, PPID: 5, Comm: "cat", Dest: "family:16"}},
	} {
		got, err := Parse([]byte(tc.line))
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v, %v\nwant %+v", tc.name, got, err, tc.want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	cat := hexField("cat", commLen)
	good := record("exec 7 5 0 0 " + cat + " /bin/cat\n")
	for i := 1; i < len(good); i++ { // a line cut at any point
		if o, err := Parse([]byte(good[:i])); err == nil {
			t.Fatalf("cut at %d accepted: %+v", i, o)
		}
	}
	for name, line := range map[string]string{
		"garbage":           "Segmentation fault",
		"binary":            "\x00\xff\x01",
		"not attached":      " __BPFTRACE_NOTIFY_PROBES_ATTACHED",
		"trailing data":     good + good,
		"unknown type":      `{"type": "surprise", "data": 1}`,
		"data not a string": `{"type": "printf", "data": {}}`,
		"wide code point":   `{"type": "printf", "data": "exec \u0100"}`,
		"no newline":        record("exec 7 5 0 0 " + cat + " /bin/cat"),
		"unknown kind":      record("attached 7 5 0 0 " + cat + " x\n"),
		"pid zero":          record("exec 0 5 0 0 " + cat + " /x\n"),
		"pid too large":     record("exec 99999999999 5 0 0 " + cat + " /x\n"),
		"bad comm":          record("exec 7 5 0 0 zz" + cat[2:] + " /x\n"),
		"short comm":        record("exec 7 5 0 0 63 61 74 /x\n"),
		"fork with path":    record("fork 7 5 0 0 " + cat + " /x\n"),
		"bad address":       record("inet 7 5 443 0 " + cat + " nowhere\n"),
		"bad port":          record("inet 7 5 70000 0 " + cat + " 192.0.2.1\n"),
		"negative loss":     `{"type": "lost_events", "data": {"events": -1}}`,
		"too long":          record("exec 7 5 0 0 " + cat + " " + strings.Repeat("x", MaxLine) + "\n"),
	} {
		o, err := Parse([]byte(line))
		if err == nil {
			t.Errorf("%s: accepted as %+v", name, o)
		} else if strings.Contains(err.Error(), "cat") {
			t.Errorf("%s: error quotes the line", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(record("open 7 5 0 0 " + hexField("cat", commLen) + " /a\xff\n")))
	f.Add([]byte(`{"type": "lost_events", "data": {"events": 1}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := Parse(b)
		if o != nil && err != nil {
			t.Fatal("both an observation and an error")
		}
	})
}

func TestDockerfileIsSelfContained(t *testing.T) {
	d := string(Dockerfile())
	for _, l := range strings.Split(d, "\n") {
		if strings.HasPrefix(l, "COPY") || strings.HasPrefix(l, "ADD") || strings.Contains(l, "--mount") || strings.Contains(l, "<<") {
			t.Errorf("needs a context or BuildKit: %.60s", l)
		}
	}
	var decoded []string
	for _, m := range regexp.MustCompile(`echo (\S+) \| base64 -d`).FindAllStringSubmatch(d, -1) {
		b, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil {
			t.Fatal(err)
		}
		decoded = append(decoded, string(b))
	}
	if !slices.Equal(decoded, []string{string(program), string(entrypoint)}) {
		t.Error("the image does not contain the embedded program and entrypoint")
	}
}

func TestRunArgsPrivileges(t *testing.T) {
	args := RunArgs("img:tag", "id")
	if !slices.Equal(args[len(args)-2:], []string{"img:tag", "id"}) {
		t.Errorf("image and container ID are not last: %v", args)
	}
	var caps []string
	for i, a := range args {
		if a == "--cap-add" {
			caps = append(caps, args[i+1])
		}
	}
	if !slices.Equal(caps, []string{"BPF", "PERFMON"}) || slices.Contains(args, "--privileged") {
		t.Errorf("unexpected privileges: %v", args)
	}
	b, _ := json.Marshal(args)
	for _, want := range []string{`"--cap-drop","ALL"`, `"--network","none"`, `"--log-driver","none"`, `"--read-only"`, `,readonly"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s", want)
		}
	}
}
