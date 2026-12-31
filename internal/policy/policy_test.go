package policy

import (
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"stairgate/internal/api"
)

func doc(t testing.TB, kind, body string) *Document {
	t.Helper()
	d, err := Parse(kind, []byte("version: 1\nkind: "+kind+"\nname: t\n"+body))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func merge(t testing.TB, docs ...*Document) (*api.Effective, []Step) {
	t.Helper()
	eff, steps, err := Merge(docs)
	if err != nil {
		t.Fatal(err)
	}
	return eff, steps
}

func note(steps []Step, layer, field string) string {
	for _, s := range steps {
		if s.Layer == layer && s.Field == field {
			return s.Note
		}
	}
	return ""
}

func TestParseRejects(t *testing.T) {
	const head = "version: 1\nkind: global\nname: t\n"
	const prof = "version: 1\nkind: profile\nname: t\n"
	host := func(h string) string { return head + "network: {egress: [{host: '" + h + "'}]}" }
	for name, in := range map[string]string{
		"empty":                    "",
		"comment only":             "# nothing\n",
		"null document":            "---\n",
		"list document":            "- a\n",
		"two documents":            head + "---\n" + head,
		"trailing document":        head + "---\n",
		"no version":               "kind: global\nname: t\n",
		"version 2":                "version: 2\nkind: global\nname: t\n",
		"version as float":         "version: 1.0\nkind: global\nname: t\n",
		"wrong kind":               "version: 1\nkind: root\nname: t\n",
		"no name":                  "version: 1\nkind: global\n",
		"path as name":             "version: 1\nkind: global\nname: ../x\n",
		"unknown key":              head + "extra: 1\n",
		"unknown nested key":       head + "limits: {ram: 1GB}\n",
		"unknown rule key":         head + "network: {egress: [{host: a.test, proto: udp}]}\n",
		"duplicate key":            head + "isolation: vm\nisolation: container\n",
		"duplicate nested key":     head + "limits: {pids: 1, pids: 2}\n",
		"anchor":                   head + "credentials: &a [x]\n",
		"alias":                    head + "credentials: &a [x]\nenvironment: {allow_env: *a}\n",
		"merge key":                head + "limits: {<<: {pids: 1}}\n",
		"tag":                      head + "isolation: !!str vm\n",
		"null section":             head + "network:\n",
		"null list":                head + "network: {egress: }\n",
		"null list item":           head + "credentials: [~]\n",
		"scalar for list":          head + "credentials: x\n",
		"fractional int":           head + "limits: {pids: 1.5}\n",
		"NaN":                      head + "limits: {cpus: .nan}\n",
		"infinity":                 head + "limits: {max_cost_usd: .inf}\n",
		"zero agents":              head + "limits: {max_agents: 0}\n",
		"zero cpus":                head + "limits: {cpus: 0}\n",
		"zero memory":              head + "limits: {memory: 0}\n",
		"zero pids":                head + "limits: {pids: 0}\n",
		"zero workspace":           head + "limits: {workspace: 0}\n",
		"negative pids":            head + "limits: {pids: -1}\n",
		"negative duration":        head + "limits: {duration: -1h}\n",
		"negative size":            head + "limits: {memory: -1GB}\n",
		"negative requests":        head + "network: {max_requests: -1}\n",
		"tokens -2":                head + "limits: {max_tokens: -2}\n",
		"cost -0.5":                head + "limits: {max_cost_usd: -0.5}\n",
		"huge size":                head + "limits: {memory: 99999999999TiB}\n",
		"huge integer":             head + "limits: {max_tokens: 99999999999999999999}\n",
		"unknown unit":             head + "limits: {memory: 1XB}\n",
		"duration without unit":    head + "limits: {duration: 8}\n",
		"unknown action":           head + "dlp: {formats: warn}\n",
		"bad pattern regex":        head + "dlp: {patterns: [{name: a, regex: '(', action: block}]}\n",
		"regex matching nothing":   head + "dlp: {patterns: [{name: a, regex: 'x*', action: block}]}\n",
		"pattern without action":   head + "dlp: {patterns: [{name: a, regex: x}]}\n",
		"repeated pattern name":    head + "dlp: {patterns: [{name: a, regex: x, action: block}, {name: a, regex: y, action: block}]}\n",
		"short canary":             head + "dlp: {canaries: [abc]}\n",
		"unknown operation":        head + "approvals: {operations: {root: {tiers: 1, ttl: 1h}}}\n",
		"tiers 3":                  head + "approvals: {operations: {egress: {tiers: 3, ttl: 1h}}}\n",
		"tiers omitted":            head + "approvals: {operations: {egress: {ttl: 1h}}}\n",
		"ttl omitted":              head + "approvals: {operations: {egress: {tiers: 1}}}\n",
		"ttl too long":             head + "approvals: {operations: {egress: {tiers: 1, ttl: 25h}}}\n",
		"timeout too long":         head + "approvals: {timeout: 25h}\n",
		"unknown class":            head + "environment: {class: staging}\n",
		"bad env name":             head + "environment: {allow_env: ['A=B']}\n",
		"bad glob":                 head + "filesystem: {deny: ['a[']}\n",
		"empty glob":               head + "filesystem: {deny: ['']}\n",
		"absolute glob":            head + "filesystem: {deny: ['/etc/x']}\n",
		"parent glob":              head + "filesystem: {deny: ['../x']}\n",
		"trailing slash glob":      head + "filesystem: {deny: ['x/']}\n",
		"glued double star":        head + "filesystem: {deny: ['a**/b']}\n",
		"bad model glob":           head + "model: {allow: ['a[']}\n",
		"empty model":              head + "model: {allow: ['']}\n",
		"port 0":                   head + "network: {egress: [{host: a.test, ports: [0]}]}\n",
		"port 65536":               head + "network: {egress: [{host: a.test, ports: [65536]}]}\n",
		"unknown purpose":          head + "network: {egress: [{host: a.test, purpose: fun}]}\n",
		"exceptions in profile":    prof + "filesystem: {exceptions: [a]}\n",
		"no exceptions in profile": prof + "filesystem: {exceptions: []}\n",
		"production in profile":    prof + "allow_production: true\n",
		"profiles in profile":      prof + "allowed_profiles: [a]\n",
		"host empty":               host(""),
		"host star":                host("*"),
		"host star dot":            host("*."),
		"host top-level wildcard":  host("*.com"),
		"host inner wildcard":      host("a.*.test"),
		"host partial wildcard":    host("a*.b.test"),
		"host IP wildcard":         host("10.0.0.*"),
		"host leading IP wildcard": host("*.0.0.1"),
		"host scheme":              host("https://a.test"),
		"host path":                host("a.test/x"),
		"host port":                host("a.test:443"),
		"host userinfo":            host("u@a.test"),
		"host trailing dot":        host("a.test."),
		"host space":               host("a .test"),
		"host short IP":            host("127.1"),
		"host hex IP":              host("0x7f000001"),
		"host integer IP":          host("2130706433"),
		"host octal IP":            host("0177.0.0.1"),
		"host CIDR":                host("10.0.0.0/8"),
		"host bracketed IPv6":      host("[::1]"),
		"host mapped IPv6":         host("::ffff:127.0.0.1"),
		"host non-ASCII":           host("ex\u0430mple.test"),
		"over 1 MiB":               head + "#" + strings.Repeat("x", maxFile),
	} {
		t.Run(name, func(t *testing.T) {
			if d, err := Parse("t", []byte(in)); err == nil {
				t.Fatalf("accepted: %+v", d)
			}
		})
	}
}

func TestParseAccepts(t *testing.T) {
	d := doc(t, "global", `
allow_production: false
filesystem: {workspace: ro, deny: ["**/secret/**", "*.PEM"], exceptions: [docs/example.env]}
network: {egress: [{host: "*.example.test", ports: [443, 8443]}, {host: 10.0.0.1, allow_private: true}], max_bytes: 25GB}
limits: {duration: 8h, memory: 4GiB, workspace: 1048576, cpus: 1.5, max_tokens: -1, max_cost_usd: -1}
credentials: []
`)
	if *d.Network.MaxBytes != 25e9 || *d.Limits.Memory != 4<<30 || *d.Limits.Workspace != 1<<20 {
		t.Error("sizes misread")
	}
	if d.Credentials == nil || d.Environment.AllowEnv != nil {
		t.Error("empty and omitted lists are not told apart")
	}
}

func TestErrorsDoNotQuoteValues(t *testing.T) {
	const value = "synthetic`canary-value"
	for _, body := range []string{
		"dlp: {canaries: '" + value + "'}",
		"dlp: {canaries: [{a: '" + value + "'}]}",
		"limits: {pids: '" + value + "'}",
		"limits: {memory: '" + value + "'}",
		"dlp: {patterns: [{name: a, regex: '(" + value + "', action: block}]}",
	} {
		_, err := Parse("t", []byte("version: 1\nkind: global\nname: t\n"+body))
		if err == nil || strings.Contains(err.Error(), "canary-value") {
			t.Errorf("%v", err)
		}
	}
}

func TestErrorsNeverContainDocumentText(t *testing.T) {
	const head = "version: 1\nkind: repository\nname: t\n"
	const raw = "RAWTEXT"
	const esc = `"\e]52;c;` + raw + `\a"`
	for name, in := range map[string]string{
		"unknown key":          head + esc + ": 1\n",
		"unknown nested key":   head + "limits: {" + esc + ": 1}\n",
		"unknown rule key":     head + "network: {egress: [{" + esc + ": 1}]}\n",
		"forged line prefix":   head + "\"x\\nline 1: " + raw + "\": 1\n",
		"backticks in key":     head + "\"`a` " + raw + " `b`\": 1\n",
		"duplicate key":        head + esc + ": 1\n" + esc + ": 2\n",
		"unknown operation":    head + "approvals: {operations: {" + esc + ": {tiers: 1, ttl: 1h}}}\n",
		"bad rule":             head + "approvals: {operations: {" + esc + ": {tiers: 9}}}\n",
		"wrong type":           head + "limits: {pids: " + esc + "}\n",
		"mapping for a list":   head + "credentials: {" + esc + ": 1}\n",
		"duration":             head + "limits: {duration: " + esc + "}\n",
		"size":                 head + "limits: {memory: " + esc + "}\n",
		"kind":                 "version: 1\nname: t\nkind: " + esc + "\n",
		"name":                 "version: 1\nkind: agent\nname: " + esc + "\n",
		"enumeration":          head + "isolation: " + esc + "\n",
		"class":                head + "environment: {class: " + esc + "}\n",
		"env name":             head + "environment: {allow_env: [" + esc + "]}\n",
		"credential":           head + "credentials: [" + esc + "]\n",
		"glob":                 head + "filesystem: {deny: [" + esc + "]}\n",
		"model":                head + "model: {allow: [" + esc + "]}\n",
		"host":                 head + "network: {egress: [{host: " + esc + "}]}\n",
		"purpose":              head + "network: {egress: [{host: a.test, purpose: " + esc + "}]}\n",
		"pattern name":         head + "dlp: {patterns: [{name: " + esc + "}]}\n",
		"pattern action":       head + "dlp: {patterns: [{name: a, regex: a, action: " + esc + "}]}\n",
		"regex":                head + "dlp: {patterns: [{name: a, regex: '(" + raw + "', action: block}]}\n",
		"unknown alias":        head + "isolation: *" + raw + "\n",
		"anchor":               head + "isolation: &" + raw + " vm\n",
		"tag":                  head + "isolation: !" + raw + " vm\n",
		"undefined tag handle": head + "isolation: !" + raw + "!x vm\n",
		"directive":            "%" + raw + " 1\n---\n" + head,
		"syntax":               head + raw + ": [\n",
		"bad escape":           head + "isolation: \"" + raw + "\\q\"\n",
		"raw control byte":     head + "isolation: " + raw + "\x1b[2J\n",
		"second document":      head + "---\n*" + raw + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse("src", []byte(in))
			if err == nil {
				t.Fatal("accepted")
			}
			if msg := err.Error(); strings.Contains(msg, raw) || strings.ContainsFunc(msg, func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Errorf("document text in %q", msg)
			}
		})
	}
	for in, want := range map[string]string{
		head + "extra: 1\n":              "line 4: ",
		head + "limits: {duration: x}\n": "line 4: not a duration",
		head + "limits: {memory: x}\n":   "line 4: not a size",
	} {
		if _, err := Parse("src", []byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v does not say %q", err, want)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	file, link := filepath.Join(dir, "p.yaml"), filepath.Join(dir, "link.yaml")
	if err := os.WriteFile(file, []byte("version: 1\nkind: agent\nname: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if d, err := Load(file); err != nil || d.Source != file {
		t.Errorf("%+v, %v", d, err)
	}
	for _, p := range []string{link, dir, filepath.Join(dir, "missing")} {
		if _, err := Load(p); err == nil {
			t.Errorf("loaded %s", p)
		}
	}
}

func TestMatchPath(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		want          bool
	}{
		{".env", ".env", true},
		{".env", "a/b/.ENV", true},
		{".env", ".env/inner", true},
		{".env", ".envrc", false},
		{"*.pem", "a/KEY.Pem", true},
		{"a/b", "a/b", true},
		{"a/b", "a/b/c/d", true},
		{"a/b", "x/a/b", false},
		{"a/b", "a/bc", false},
		{"a/*", "a/b", true},
		{"a/*", "a/b/c", false},
		{"a/*.go", "a/b/c.go", false},
		{"a/**", "a/b/c", true},
		{"a/**", "ab", false},
		{"**/x", "x", true},
		{"**/x", "a/b/x", true},
		{"**/x/*.key", "a/x/b/x/c.key", true},
		{"a/**/b/**/c", "a/1/b/2/3/c", true},
		{"a/**/b/**/c", "a/1/2/3/c", false},
		{"**", "anything/at/all", true},
		{"secret", "./a//SECRET", true},
		{"secret", "a/../secret", true},
		{"\u212aey", "key", true}, // Kelvin sign
		{"pass", "pa\u017f\u017f", true},
		{"a[", "a[", false},
	} {
		if got := MatchPath(c.pattern, c.path); got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v", c.pattern, c.path, got)
		}
	}
	// Many wildcards must not take exponential time.
	MatchPath(strings.Repeat("**/a/", 200)+"b", strings.Repeat("a/", 2000)+"c")
}

func TestMergeOrder(t *testing.T) {
	g, p, r := doc(t, "global", ""), doc(t, "profile", ""), doc(t, "repository", "")
	merge(t, g, p, r)
	merge(t, g, r)
	merge(t)
	for _, docs := range [][]*Document{{g, g}, {p, g}, {g, r, p}, {p, p}, {nil}, {{Version: 1, Kind: "global"}}} {
		if _, _, err := Merge(docs); err == nil {
			t.Error("accepted a wrong stack")
		}
	}
	bad := doc(t, "global", "")
	nan := math.NaN()
	bad.Limits.CPUs = &nan
	if _, _, err := Merge([]*Document{bad}); err == nil {
		t.Error("accepted an invalid document built in code")
	}
}

func TestMergeTightens(t *testing.T) {
	g := doc(t, "global", `
filesystem: {deny: [a], exceptions: [x]}
network: {egress: [{host: "*.example.test"}], max_requests: 50000}
model: {allow: ["m-*"], telemetry: true}
dlp: {formats: detect, patterns: [{name: p, regex: abc, action: block}], canaries: [canary-one]}
limits: {pids: 5000, max_tokens: -1, min_free_disk: 1GB}
approvals: {operations: {egress: {tiers: 1, ttl: 1h}, file: {tiers: 2, ttl: 1h}}, unattended: terminate}
environment: {class: preproduction, allow_env: [A, B]}
credentials: [c]
isolation: vm
`)
	p := doc(t, "profile", `
filesystem: {workspace: ro, deny: [b, a]}
network: {egress: [{host: api.example.test}, {host: other.test}]}
model: {allow: ["*"], telemetry: false}
dlp: {patterns: [{name: p, regex: abc, action: detect}], canaries: [canary-two]}
limits: {pids: 9000, max_tokens: 100, min_free_disk: 2GB}
approvals: {operations: {egress: {tiers: 2, ttl: 2h}, apply: {tiers: 1, ttl: 1h}}, unattended: pause}
environment: {allow_env: [B, C]}
isolation: container
`)
	eff, steps := merge(t, g, p)
	if eff.Workspace != "ro" || eff.Isolation != "vm" || eff.Telemetry || eff.DLP.Formats != "redact" || eff.Approvals.Unattended != "terminate" {
		t.Errorf("scalars: %+v", eff)
	}
	if !slices.Equal(eff.FSDeny, []string{"a", "b"}) || !slices.Equal(eff.Env, []string{"B"}) || !slices.Equal(eff.Credentials, []string{"c"}) {
		t.Errorf("lists: %+v", eff)
	}
	if l := eff.Limits; l.PIDs != 5000 || l.MaxTokens != 100 || l.MinFreeDiskBytes != 2e9 || l.NetworkRequests != 50000 {
		t.Errorf("limits: %+v", l)
	}
	if len(eff.DLP.Patterns) != 1 || eff.DLP.Patterns[0].Action != "block" || len(eff.DLP.Canaries) != 2 {
		t.Error("dlp lists")
	}
	if want := map[string]api.ApprovalRule{"egress": {Tiers: 2, TTL: time.Hour}}; !reflect.DeepEqual(eff.Approvals.Operations, want) {
		t.Errorf("approvals: %+v", eff.Approvals)
	}
	for _, f := range []string{"network.egress", "model.allow", "dlp.patterns", "limits.pids", "approvals.operations", "approvals.unattended", "environment.allow_env", "isolation"} {
		if note(steps, "profile:t", f) == "" {
			t.Errorf("%s: a looser request was ignored silently", f)
		}
	}
	for _, s := range steps {
		if strings.Contains(fmt.Sprint(s), "canary-") {
			t.Error("a step shows a canary")
		}
	}
	id := eff.ID
	eff.ID = ""
	if id != api.Digest(eff) {
		t.Error("ID is not the digest")
	}
}

func TestLowerLayersCannotIntroducePermissions(t *testing.T) {
	r := doc(t, "repository", `
network: {egress: [{host: a.test}]}
model: {allow: ["*"], telemetry: true}
approvals: {operations: {file: {tiers: 1, ttl: 1h}}}
environment: {allow_env: [A]}
credentials: [c]
`)
	eff, steps := merge(t, doc(t, "global", ""), r)
	if ok, _, _ := api.EgressAllowed(eff, nil, time.Time{}, "a.test", 443); ok || api.ModelAllowed(eff, "m") || eff.Telemetry ||
		len(eff.Approvals.Operations)+len(eff.Env)+len(eff.Credentials) != 0 {
		t.Errorf("%+v", eff)
	}
	for _, f := range []string{"network.egress", "model.allow", "model.telemetry", "approvals.operations", "environment.allow_env", "credentials"} {
		if note(steps, "repository:t", f) == "" {
			t.Errorf("%s has no note", f)
		}
	}
}

func TestAllowPrivateNeedsGlobal(t *testing.T) {
	private := `network: {egress: [{host: a.test, allow_private: true}]}`
	for _, c := range []struct {
		global string
		want   bool
	}{{"", false}, {`network: {egress: [{host: a.test}]}`, false}, {private, true}} {
		eff, _ := merge(t, doc(t, "global", c.global), doc(t, "profile", private))
		if ok, got, _ := api.EgressAllowed(eff, nil, time.Time{}, "a.test", 443); !ok || got != c.want {
			t.Errorf("global %q: ok %v private %v", c.global, ok, got)
		}
	}
}

func TestEnvironmentClass(t *testing.T) {
	class := func(kind, c string) *Document { return doc(t, kind, "environment: {class: "+c+"}") }
	allow := doc(t, "global", "allow_production: true")
	for _, c := range []struct {
		docs []*Document
		want string
	}{
		{nil, "development"},
		{[]*Document{class("profile", "production")}, ""},
		{[]*Document{class("global", "production")}, ""},
		{[]*Document{allow, class("agent", "production")}, "production"},
		{[]*Document{class("profile", "preproduction"), class("agent", "development")}, "preproduction"},
		{[]*Document{class("profile", "laboratory")}, "laboratory"},
		{[]*Document{class("profile", "laboratory"), class("agent", "laboratory")}, "laboratory"},
		{[]*Document{class("profile", "laboratory"), class("agent", "development")}, ""},
		{[]*Document{class("profile", "development"), class("agent", "laboratory")}, ""},
		{[]*Document{class("repository", "laboratory")}, ""},
	} {
		eff, _, err := Merge(c.docs)
		if (err != nil) != (c.want == "") || err == nil && eff.Environment != c.want {
			t.Errorf("want %q, got %+v, %v", c.want, eff, err)
		}
	}
}

func TestCredentialsNeedAGrantedClass(t *testing.T) {
	class := func(kind, c string) *Document {
		d := doc(t, kind, "credentials: [c]")
		d.Environment.Class = c
		return d
	}
	allow := class("global", "")
	yes := true
	allow.AllowProduction = &yes
	for name, c := range map[string]struct {
		docs []*Document
		want bool
	}{
		"nobody sets a class":     {[]*Document{class("profile", "")}, false},
		"profile development":     {[]*Document{class("profile", "development")}, false},
		"profile preproduction":   {[]*Document{class("profile", "preproduction")}, true},
		"global preproduction":    {[]*Document{class("global", "preproduction"), class("profile", "")}, true},
		"laboratory":              {[]*Document{class("profile", "laboratory")}, true},
		"repository raises":       {[]*Document{class("profile", ""), class("repository", "preproduction")}, false},
		"workstream raises":       {[]*Document{class("profile", "development"), class("workstream", "preproduction")}, false},
		"agent raises":            {[]*Document{class("global", ""), class("agent", "preproduction")}, false},
		"repository repeats":      {[]*Document{class("profile", "preproduction"), class("repository", "preproduction")}, true},
		"raised on to production": {[]*Document{allow, class("profile", "preproduction"), class("agent", "production")}, false},
	} {
		eff, steps := merge(t, c.docs...)
		v := Simulate(eff, api.Operation{Op: api.OpCredential, Target: "c"})
		if got := len(eff.Credentials) == 1; got != c.want || !got && (v.Decision != api.Deny || steps[len(steps)-1].Note == "") {
			t.Errorf("%s: credentials %v, %+v", name, eff.Credentials, v)
		}
	}
}

func TestProcessMonitorDefaultsToRequired(t *testing.T) {
	for _, c := range []struct{ global, profile, agent, want string }{
		{"", "", "", "required"},
		{"", "", "best_effort", "required"},
		{"", "best_effort", "", "best_effort"},
		{"best_effort", "", "off", "best_effort"},
		{"best_effort", "required", "", "required"},
		{"required", "best_effort", "", "required"},
		{"off", "off", "", "best_effort"},
		{"", "best_effort", "required", "required"},
	} {
		var docs []*Document
		for i, v := range []string{c.global, c.profile, c.agent} {
			d := doc(t, []string{"global", "profile", "agent"}[i], "")
			d.Observability.Process = v
			docs = append(docs, d)
		}
		if eff, _ := merge(t, docs...); eff.ProcessMonitor != c.want {
			t.Errorf("%+v: got %s", c, eff.ProcessMonitor)
		}
	}
	if eff, _ := merge(t); eff.ProcessMonitor != "required" {
		t.Error("an empty stack does not require the monitor")
	}
}

func TestAllowedProfiles(t *testing.T) {
	g := doc(t, "global", "allowed_profiles: [t]")
	merge(t, g, doc(t, "profile", ""))
	other := doc(t, "profile", "")
	other.Name = "other"
	for _, docs := range [][]*Document{{g}, {g, other}, {doc(t, "global", "allowed_profiles: []"), other}} {
		if _, _, err := Merge(docs); err == nil {
			t.Error("accepted a profile that global does not allow")
		}
	}
}

func TestSimulate(t *testing.T) {
	eff, _ := merge(t, doc(t, "global", `
filesystem: {deny: [vault]}
network: {egress: [{host: a.test}, {host: "*.b.test", ports: [8443]}]}
approvals: {operations: {egress: {tiers: 1, ttl: 1h}, file: {tiers: 1, ttl: 1h}, credential: {tiers: 2, ttl: 1h}, budget: {tiers: 1, ttl: 1h}}}
environment: {class: preproduction}
credentials: [c]
`))
	for _, c := range []struct {
		op, target, env string
		want            api.Decision
	}{
		{"egress", "a.test:443", "", api.Allow},
		{"egress", "A.test.:443", "", api.Allow},
		{"egress", "x.b.test:8443", "", api.Allow},
		{"egress", "b.test:8443", "", api.RequireApproval},
		{"egress", "a.test:80", "", api.RequireApproval},
		{"egress", "C.test:443", "", api.Deny}, // a grant would never match this form
		{"egress", "c.test:0443", "", api.Deny},
		{"egress", "*.c.test:443", "", api.Deny},
		{"egress", "c.test", "", api.Deny},
		{"egress", "c.test:0", "", api.Deny},
		{"egress", "a.test:443", "production", api.Deny},
		{"egress", "a.test:443", "laboratory", api.Deny},
		{"file", ".env", "", api.RequireApproval},
		{"file", "x/Vault/k", "", api.Deny},
		{"file", "x/../vault", "", api.Deny},
		{"file", "../x", "", api.Deny},
		{"file", "/etc/x", "", api.Deny},
		{"credential", "c", "", api.RequireApproval},
		{"credential", "d", "", api.Deny},
		{"budget", "tokens=100", "", api.RequireApproval},
		{"budget", "cost_usd=0.5", "", api.RequireApproval},
		{"budget", "tokens=0", "", api.Deny},
		{"budget", "tokens=-5", "", api.Deny},
		{"budget", "cost_usd=0.00", "", api.Deny},
		{"budget", "cost_usd=NaN", "", api.Deny},
		{"apply", "/repo", "", api.Deny},
		{"shell", "x", "", api.Deny},
	} {
		if v := Simulate(eff, api.Operation{Op: c.op, Target: c.target, Environment: c.env}); v.Decision != c.want || v.By == "" || v.Reason == "" {
			t.Errorf("%s %s %s: %+v, want %s", c.op, c.target, c.env, v, c.want)
		}
	}
}

func TestBuiltinProfiles(t *testing.T) {
	want := []string{"development", "laboratory", "overnight", "preproduction", "readonly", "restricted"}
	if !slices.Equal(Profiles(), want) {
		t.Fatal(Profiles())
	}
	for _, name := range want {
		d, err := Builtin(name)
		if err != nil {
			t.Fatal(err)
		}
		eff, steps := merge(t, d)
		for _, s := range steps {
			if s.Note != "" {
				t.Errorf("%s asks for more than the built-in defaults: %+v", name, s)
			}
		}
		if d.Name != name || eff.Telemetry || api.ModelAllowed(eff, "claude-mythos-1") || !api.ModelAllowed(eff, "claude-sonnet-4-5") {
			t.Errorf("%s: name, telemetry or models", name)
		}
		if (eff.ProcessMonitor == "required") == (name == "development") {
			t.Errorf("%s: monitor %s", name, eff.ProcessMonitor)
		}
		if ok, _, _ := api.EgressAllowed(eff, nil, time.Time{}, "pypi.org", 443); ok != (name == "development") {
			t.Errorf("%s: registry reachable is %v", name, ok)
		}
		if v := Simulate(eff, api.Operation{Op: api.OpApply, Target: "/r"}); v.Decision == api.Allow {
			t.Errorf("%s: a patch can be applied without an approval", name)
		}
		if name == "overnight" { // whatever an agent can ask for stays refused
			for op, target := range map[string]string{api.OpEgress: "example.com:443", api.OpFile: ".env", api.OpBudget: "tokens=1", api.OpCredential: "x"} {
				if v := Simulate(eff, api.Operation{Op: op, Target: target}); v.Decision != api.Deny {
					t.Errorf("overnight: %s is %s", op, v.Decision)
				}
			}
		}
	}
	for _, name := range []string{"", "../policy/document", "profiles.go", "Development"} {
		if _, err := Builtin(name); err == nil {
			t.Errorf("built-in %q", name)
		}
	}
}

// randomDocument states each field with some probability, over small value
// sets so that layers interact.
func randomDocument(r *rand.Rand, kind string, all bool) *Document {
	d := &Document{Version: 1, Kind: kind, Name: "r"}
	has := func() bool { return all || r.IntN(2) == 0 }
	pick := func(v []string) string { return v[r.IntN(len(v))] }
	some := func(v []string) []string {
		out := []string{}
		for _, s := range v {
			if r.IntN(2) == 0 {
				out = append(out, s)
			}
		}
		return out
	}
	if has() {
		d.Filesystem.Workspace = pick(workspaces)
		d.Isolation = pick(isolations)
		d.Observability.Process = pick(monitors)
		d.Approvals.Unattended = pick(unattended)
		d.Environment.Class = pick(classes)
	}
	if has() {
		d.Filesystem.Deny = some([]string{"a", "b/*", "**/c"})
	}
	if has() {
		d.Network.Egress = []api.EgressRule{}
		for _, h := range some([]string{"a.test", "*.b.test", "x.b.test", "10.0.0.1"}) {
			rule := api.EgressRule{Host: h, AllowPrivate: r.IntN(2) == 0}
			if r.IntN(2) == 0 {
				rule.Ports = []int{80, 443}
			}
			d.Network.Egress = append(d.Network.Egress, rule)
		}
	}
	if has() {
		d.Model.Allow = some([]string{"*", "m-*", "m-1", "n-?"})
	}
	if has() {
		b := r.IntN(2) == 0
		d.Model.Telemetry = &b
	}
	if has() {
		d.DLP = DLP{Formats: pick(actions), Entropy: pick(actions), Canary: pick(actions), Canaries: some([]string{"canary-1", "canary-2"})}
		for _, n := range some([]string{"p", "q"}) {
			d.DLP.Patterns = append(d.DLP.Patterns, api.DLPPattern{Name: n, Regex: n, Action: pick(actions)})
		}
	}
	n := func() int64 { return int64(1+r.IntN(20)) << 20 }
	if has() {
		pids, mem, disk, cost, tokens, reqs := 1+r.IntN(5000), Size(n()*1000), Size(n()*1000), float64(r.IntN(300)-1), n()*20, n()
		if r.IntN(4) == 0 {
			tokens = -1
		}
		cpus, dur, agents, tries := float64(1+r.IntN(8)), Duration(r.IntN(20))*Duration(time.Hour), 1+r.IntN(9), r.IntN(9)
		ws, bytes := Size(n()*1000), Size(n()*1000)
		d.Limits = Limits{&agents, &dur, &tries, &cpus, &mem, &pids, &ws, &disk, &tokens, &cost}
		d.Network.MaxBytes, d.Network.MaxRequests = &bytes, &reqs
		d.Approvals.Timeout = &dur
	}
	if has() {
		d.Approvals.Operations = map[string]Rule{}
		for _, op := range some(operations) {
			d.Approvals.Operations[op] = Rule{1 + r.IntN(2), Duration(1+r.IntN(20)) * Duration(time.Hour)}
		}
	}
	if has() {
		d.Environment.AllowEnv = some([]string{"A", "B", "C"})
	}
	if has() {
		d.Credentials = some([]string{"c", "d"})
	}
	return d
}

// looserThan names something that b permits and a does not.
func looserThan(a, b *api.Effective) string {
	rank := map[api.Decision]int{api.Deny: 0, api.RequireApproval: 1, api.Allow: 2}
	for op, targets := range map[string][]string{
		api.OpEgress:     {"a.test:443", "a.test:80", "b.test:443", "x.b.test:443", "x.b.test:80", "y.x.b.test:443", "10.0.0.1:443", "c.test:443"},
		api.OpFile:       {"a", "x/a", "b/x", "c", "x/c", "d"},
		api.OpCredential: {"c", "d", "e"},
		api.OpBudget:     {"tokens=1"},
		api.OpApply:      {"/r"},
	} {
		for _, target := range targets {
			o := api.Operation{Op: op, Target: target}
			if rank[Simulate(b, o).Decision] > rank[Simulate(a, o).Decision] {
				return op + " " + target
			}
			if host, port, ok := strings.Cut(target, ":"); ok {
				p := 443
				if port == "80" {
					p = 80
				}
				_, pa, _ := api.EgressAllowed(a, nil, time.Time{}, host, p)
				if ok, pb, _ := api.EgressAllowed(b, nil, time.Time{}, host, p); ok && pb && !pa {
					return "private " + target
				}
			}
		}
		if rb, ok := b.Approvals.Operations[op]; ok {
			if ra := a.Approvals.Operations[op]; rb.Tiers < ra.Tiers || rb.TTL > ra.TTL {
				return "approval rule " + op
			}
		}
	}
	for _, m := range []string{"m-1", "m-2", "n-1", "n-22", "z"} {
		if api.ModelAllowed(b, m) && !api.ModelAllowed(a, m) {
			return "model " + m
		}
	}
	la, lb := a.Limits, b.Limits
	unlimited := func(v float64) float64 {
		if v < 0 {
			return math.Inf(1)
		}
		return v
	}
	stronger := func(order []string, x, y string) bool { return slices.Index(order, x) > slices.Index(order, y) }
	subset := func(small, big []string) bool {
		return !slices.ContainsFunc(small, func(s string) bool { return !slices.Contains(big, s) })
	}
	for what, bad := range map[string]bool{
		"max_agents":    lb.MaxAgents > la.MaxAgents,
		"duration":      lb.Duration > la.Duration,
		"attempts":      lb.Attempts > la.Attempts,
		"cpus":          lb.CPUs > la.CPUs,
		"memory":        lb.MemoryBytes > la.MemoryBytes,
		"pids":          lb.PIDs > la.PIDs,
		"workspace":     lb.WorkspaceBytes > la.WorkspaceBytes,
		"min_free_disk": lb.MinFreeDiskBytes < la.MinFreeDiskBytes,
		"bytes":         lb.NetworkBytes > la.NetworkBytes,
		"requests":      lb.NetworkRequests > la.NetworkRequests,
		"tokens":        unlimited(float64(lb.MaxTokens)) > unlimited(float64(la.MaxTokens)),
		"cost":          unlimited(lb.MaxCostUSD) > unlimited(la.MaxCostUSD),
		"timeout":       b.Approvals.Timeout > a.Approvals.Timeout,
		"telemetry":     b.Telemetry && !a.Telemetry,
		"workspace rw":  stronger(workspaces, a.Workspace, b.Workspace),
		"isolation":     stronger(isolations, a.Isolation, b.Isolation),
		"monitor":       stronger(monitors, a.ProcessMonitor, b.ProcessMonitor),
		"unattended":    stronger(unattended, a.Approvals.Unattended, b.Approvals.Unattended),
		"class":         stronger(classes, a.Environment, b.Environment),
		"formats":       stronger(actions, a.DLP.Formats, b.DLP.Formats),
		"entropy":       stronger(actions, a.DLP.Entropy, b.DLP.Entropy),
		"canary":        stronger(actions, a.DLP.Canary, b.DLP.Canary),
		"canaries":      !subset(a.DLP.Canaries, b.DLP.Canaries),
		"deny":          !subset(a.FSDeny, b.FSDeny),
		"exceptions":    !subset(b.FSExceptions, a.FSExceptions),
		"env":           !subset(b.Env, a.Env),
		"credentials":   !subset(b.Credentials, a.Credentials),
		"patterns": slices.ContainsFunc(a.DLP.Patterns, func(p api.DLPPattern) bool {
			return !slices.ContainsFunc(b.DLP.Patterns, func(q api.DLPPattern) bool {
				return p.Name == q.Name && p.Regex == q.Regex && !stronger(actions, p.Action, q.Action)
			})
		}),
	} {
		if bad {
			return what
		}
	}
	return ""
}

// Adding a layer below an existing stack never permits anything new. A profile
// may introduce a permission on which global is silent, or a class that permits
// credentials, so for that step global states every field and the class is equal.
func TestLowerLayersOnlyTighten(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	yes := true
	for i := range 1500 {
		full := i%2 == 0
		var stack []*Document
		for k, kind := range kinds {
			if k > 0 && r.IntN(4) == 0 {
				continue
			}
			d := randomDocument(r, kind, k == 0 && full)
			if k == 0 {
				d.AllowProduction = &yes
			}
			if k == 1 && full {
				d.Environment.Class = stack[0].Environment.Class
			}
			if k > 1 || k == 1 && full {
				before, _ := merge(t, stack...)
				after, _ := merge(t, append(slices.Clone(stack), d)...)
				if what := looserThan(before, after); what != "" {
					t.Fatalf("case %d: adding %s loosened %s\nbefore %+v\nafter  %+v", i, kind, what, before, after)
				}
			}
			stack = append(stack, d)
		}
	}
}

func TestMergeDoesNotAliasDocuments(t *testing.T) {
	g := doc(t, "global", "network: {egress: [{host: a.test, ports: [80]}]}\nmodel: {allow: [m]}\nenvironment: {allow_env: [A, B]}\n")
	want := api.Digest(g)
	eff, _ := merge(t, g, doc(t, "profile", "environment: {allow_env: [B]}"))
	eff.Egress[0].Rules[0].Ports[0] = 1
	eff.Models[0][0] = "x"
	if api.Digest(g) != want {
		t.Error("the effective policy shares memory with its documents")
	}
}
