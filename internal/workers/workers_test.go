package workers

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"stairgate/internal/api"
)

func validSpec() Spec {
	return Spec{Session: "s-1", Agent: "a1", Image: "stairgate/worker-x:1",
		Policy: &api.Effective{Workspace: "rw", Limits: api.Limits{CPUs: 1, MemoryBytes: 1 << 30, PIDs: 100, WorkspaceBytes: 1 << 30}},
		Init:   api.InitConfig{Argv: []string{"true"}}}
}

func TestSpecValidation(t *testing.T) {
	s := validSpec()
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Spec){
		"option as session":       func(s *Spec) { s.Session = "--privileged" },
		"dot joins names":         func(s *Spec) { s.Session = "a.b" },
		"no agent":                func(s *Spec) { s.Agent = "" },
		"newline in workload":     func(s *Spec) { s.Workload = "a\nb" },
		"zero cpus is not none":   func(s *Spec) { s.Policy.Limits.CPUs = 0 },
		"zero memory is not none": func(s *Spec) { s.Policy.Limits.MemoryBytes = 0 },
		"zero pids is not none":   func(s *Spec) { s.Policy.Limits.PIDs = 0 },
		"negative pids":           func(s *Spec) { s.Policy.Limits.PIDs = -1 },
		"zero workspace":          func(s *Spec) { s.Policy.Limits.WorkspaceBytes = 0 },
		"unknown workspace mode":  func(s *Spec) { s.Policy.Workspace = "" },
		"image as option":         func(s *Spec) { s.Image = "--privileged" },
		"managed over workspace":  func(s *Spec) { s.ManagedDir, s.Managed = "/workspace/x", map[string][]byte{"a": nil} },
		"managed over everything": func(s *Spec) { s.ManagedDir, s.Managed = "/", map[string][]byte{"a": nil} },
		"managed over the socket": func(s *Spec) { s.ManagedDir, s.Managed = "/run", map[string][]byte{"a": nil} },
		"mount option injection":  func(s *Spec) { s.ManagedDir, s.Managed = "/etc/x,readonly=false", map[string][]byte{"a": nil} },
		"managed file escapes":    func(s *Spec) { s.ManagedDir, s.Managed = "/etc/x", map[string][]byte{"../a": nil} },
		"lab network elsewhere":   func(s *Spec) { s.LabNetwork = "lab" },
		"host network":            func(s *Spec) { s.LabNetwork, s.Policy.Environment = "host", "laboratory" },
	} {
		s := validSpec()
		if change(&s); s.validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWorkerArguments(t *testing.T) {
	u := &Unit{e: &Engine{Owner: "abcd"}, s: validSpec(), cpus: 1}
	args := u.workerArgs("n", roleWorker, true)
	for _, pair := range [][2]string{
		{"--network", "none"}, {"--cap-drop", "ALL"}, {"--security-opt", "no-new-privileges"}, {"--user", "10001:10001"},
		{"--memory", "1073741824"}, {"--memory-swap", "1073741824"}, {"--pids-limit", "100"}, {"--log-driver", "none"}, {"--label", "stairgate.owner=abcd"},
		{"--mount", "type=volume,src=sg.abcd.s-1.a1.workspace,dst=/workspace,volume-nocopy,readonly"},
	} {
		found := false
		for i := 1; i < len(args); i++ {
			found = found || args[i-1] == pair[0] && args[i] == pair[1]
		}
		if !found {
			t.Errorf("missing %s %s", pair[0], pair[1])
		}
	}
	if !slices.Contains(args, "--read-only") {
		t.Error("the root is writable")
	}
	for workspace, want := range map[string]string{"rw": ":rw,exec,", "ro": ":rw,noexec,"} {
		p := *u.s.Policy
		p.Workspace = workspace
		w := &Unit{e: u.e, s: u.s, cpus: 1}
		w.s.Policy = &p
		all := strings.Join(w.workerArgs("n", roleWorker, true), " ")
		if !strings.Contains(all, "/tmp"+want) || !strings.Contains(all, "/home/agent"+want) {
			t.Errorf("workspace %s: %s", workspace, all)
		}
	}
	for _, a := range args {
		if a == "--privileged" || a == "-v" || a == "--volume" || strings.Contains(a, "docker.sock") || strings.Contains(a, "type=bind") || strings.Contains(a, "unconfined") {
			t.Errorf("forbidden argument %q", a)
		}
	}
}

func TestHosts(t *testing.T) {
	for host, ok := range map[string]bool{
		"unix:///var/run/docker.sock": true, "ssh://ops@worker.example": true, "ssh://worker.example:2222": true,
		"": false, "tcp://10.0.0.1:2375": false, "http://x": false, "unix://": false, "unix://relative/x": false, "npipe:////./pipe/x": false,
		"ssh://": false, "ssh://-oProxyCommand=x": false, "ssh://-oX@host": false, "ssh://u:p@host": false,
	} {
		if err := checkHost(host); (err == nil) != ok {
			t.Errorf("%q: %v", host, err)
		}
	}
}

func TestOwnerIsRequired(t *testing.T) {
	e := &Engine{Host: "unix:///nonexistent"}
	if _, err := e.List(t.Context()); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Errorf("list: %v", err)
	}
	if err := e.Remove(t.Context(), "s", "", false); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Errorf("remove: %v", err)
	}
	if _, err := e.Provision(t.Context(), validSpec()); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Errorf("provision: %v", err)
	}
}

func TestVMNames(t *testing.T) {
	for _, bad := range []string{"", "-x", "x-", "../prowler", "X", "a b", "a/b", strings.Repeat("a", 25)} {
		if DeleteVM(t.Context(), bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestBuildTag(t *testing.T) {
	b := func() *build {
		return &build{Name: "stairgate/x", Args: map[string]string{"A": "1"}, Labels: map[string]string{"l": "1"}, Files: map[string][]byte{"Dockerfile": []byte("FROM x")}}
	}
	tag := b().tag()
	if b().tag() != tag {
		t.Error("the tag is not stable")
	}
	for name, change := range map[string]func(*build){
		"args":   func(b *build) { b.Args["A"] = "2" },
		"labels": func(b *build) { b.Labels["l"] = "2" },
		"files":  func(b *build) { b.Files["f"] = nil },
	} {
		x := b()
		if change(x); x.tag() == tag {
			t.Errorf("a change of %s kept the tag", name)
		}
	}
}

func TestInitEnvFile(t *testing.T) {
	for shift := range 4 {
		config := strings.Repeat("x", shift) + strings.Repeat("\U0001f600", initChunk)
		b, err := io.ReadAll(initEnvFile([]byte(config)))
		if err != nil {
			t.Fatal(err)
		}
		joined := ""
		for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
			part, ok := strings.CutPrefix(line, initEnv+strconv.Itoa(i)+"=")
			if !ok || !utf8.ValidString(part) || len(line) >= 64<<10 {
				t.Fatalf("shift %d: bad line %d of %d bytes", shift, i, len(line))
			}
			joined += part
		}
		if joined != config {
			t.Errorf("shift %d: the parts do not add up", shift)
		}
	}
}
