package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"stairgate/internal/api"
)

type Filesystem struct {
	Workspace  string   `yaml:"workspace"`  // rw or ro
	Deny       []string `yaml:"deny"`       // MatchPath patterns
	Exceptions []string `yaml:"exceptions"` // global only
}

type Network struct {
	Egress      []api.EgressRule `yaml:"egress"`
	MaxBytes    *Size            `yaml:"max_bytes"`
	MaxRequests *int64           `yaml:"max_requests"`
}

type Model struct {
	Allow     []string `yaml:"allow"` // path.Match patterns over model IDs
	Telemetry *bool    `yaml:"telemetry"`
}

type DLP struct {
	Formats  string           `yaml:"formats"`
	Entropy  string           `yaml:"entropy"`
	Canary   string           `yaml:"canary"`
	Patterns []api.DLPPattern `yaml:"patterns"`
	Canaries []string         `yaml:"canaries"`
}

type Limits struct {
	MaxAgents   *int      `yaml:"max_agents"`
	Duration    *Duration `yaml:"duration"`
	Attempts    *int      `yaml:"attempts"`
	CPUs        *float64  `yaml:"cpus"`
	Memory      *Size     `yaml:"memory"`
	PIDs        *int      `yaml:"pids"`
	Workspace   *Size     `yaml:"workspace"`
	MinFreeDisk *Size     `yaml:"min_free_disk"`
	MaxTokens   *int64    `yaml:"max_tokens"`   // -1 is unlimited
	MaxCostUSD  *float64  `yaml:"max_cost_usd"` // -1 is unlimited
}

type Approvals struct {
	Operations map[string]Rule `yaml:"operations"`
	Unattended string          `yaml:"unattended"` // pause or terminate
	Timeout    *Duration       `yaml:"timeout"`
}

type Rule struct {
	Tiers int      `yaml:"tiers"`
	TTL   Duration `yaml:"ttl"`
}

type Environment struct {
	Class    string   `yaml:"class"`
	AllowEnv []string `yaml:"allow_env"`
}

type Observability struct {
	Process string `yaml:"process"`
}

// Each list runs from loosest to strictest.
var (
	kinds        = []string{"global", "profile", "repository", "workstream", "agent"}
	workspaces   = []string{"rw", "ro"}
	actions      = []string{"off", "detect", "redact", "block"}
	isolations   = []string{"container", "vm"}
	monitors     = []string{"off", "best_effort", "required"}
	unattended   = []string{"pause", "terminate"}
	classes      = []string{"development", "preproduction", "production"} // laboratory is not comparable
	credentialed = []string{"preproduction", laboratory}                  // classes in which credentials can be issued
	purposes     = []string{"registry", "service", "laboratory"}
	operations   = []string{api.OpEgress, api.OpFile, api.OpCredential, api.OpBudget, api.OpApply}
)

const (
	laboratory = "laboratory"
	production = "production"

	maxTTL     = 24 * time.Hour
	maxTimeout = 24 * time.Hour
)

var (
	nameForm  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	envForm   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	modelForm = regexp.MustCompile(`^[!-~]{1,128}$`)
	labelForm = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)
	numeric   = regexp.MustCompile(`^([0-9]+|0[xX][0-9A-Fa-f]*)$`)
)

func (d *Document) validate() error {
	if d.Version != 1 {
		return errors.New("version must be 1")
	}
	if !slices.Contains(kinds, d.Kind) {
		return fmt.Errorf("kind must be one of %s", strings.Join(kinds, ", "))
	}
	if !nameForm.MatchString(d.Name) {
		return errors.New("name must be 1 to 64 letters, digits, dots, underscores or hyphens")
	}
	if d.Kind != "global" {
		switch {
		case d.AllowProduction != nil:
			return errors.New("allow_production is only valid in a global document")
		case d.AllowedProfiles != nil:
			return errors.New("allowed_profiles is only valid in a global document")
		case d.Filesystem.Exceptions != nil:
			return errors.New("filesystem.exceptions is only valid in a global document")
		}
	}
	for _, e := range []struct {
		field, value string
		of           []string
	}{
		{"filesystem.workspace", d.Filesystem.Workspace, workspaces},
		{"dlp.formats", d.DLP.Formats, actions},
		{"dlp.entropy", d.DLP.Entropy, actions},
		{"dlp.canary", d.DLP.Canary, actions},
		{"isolation", d.Isolation, isolations},
		{"observability.process", d.Observability.Process, monitors},
		{"approvals.unattended", d.Approvals.Unattended, unattended},
		{"environment.class", d.Environment.Class, append([]string{laboratory}, classes...)},
	} {
		if e.value != "" && !slices.Contains(e.of, e.value) {
			return fmt.Errorf("%s must be one of %s", e.field, strings.Join(e.of, ", "))
		}
	}
	return errors.Join(
		each("allowed_profiles", d.AllowedProfiles, matches(nameForm)),
		each("filesystem.deny", d.Filesystem.Deny, checkGlob),
		each("filesystem.exceptions", d.Filesystem.Exceptions, checkGlob),
		each("network.egress", d.Network.Egress, checkEgress),
		each("model.allow", d.Model.Allow, checkModel),
		each("dlp.canaries", d.DLP.Canaries, func(s string) error {
			if len(s) < 8 || len(s) > 4096 {
				return errors.New("must be 8 to 4096 bytes")
			}
			return nil
		}),
		checkPatterns(d.DLP.Patterns),
		each("environment.allow_env", d.Environment.AllowEnv, matches(envForm)),
		each("credentials", d.Credentials, matches(nameForm)),
		checkOperations(d.Approvals.Operations),
		between("approvals.timeout", d.Approvals.Timeout, 0, Duration(maxTimeout)),
		checkLimits(&d.Limits, &d.Network),
	)
}

func each[T any](field string, list []T, check func(T) error) error {
	for i, v := range list {
		if err := check(v); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
	}
	return nil
}

func matches(re *regexp.Regexp) func(string) error {
	return func(s string) error {
		if !re.MatchString(s) {
			return errors.New("invalid name")
		}
		return nil
	}
}

func checkOperations(ops map[string]Rule) error {
	for op, r := range ops {
		switch {
		case !slices.Contains(operations, op):
			return fmt.Errorf("approvals.operations: unknown operation; have %s", strings.Join(operations, ", "))
		case r.Tiers != 1 && r.Tiers != 2:
			return fmt.Errorf("approvals.operations.%s: tiers must be 1 or 2", op)
		case r.TTL < Duration(time.Second) || r.TTL > Duration(maxTTL):
			return fmt.Errorf("approvals.operations.%s: ttl must be between 1s and %s", op, maxTTL)
		}
	}
	return nil
}

func checkPatterns(list []api.DLPPattern) error {
	seen := map[string]bool{}
	return each("dlp.patterns", list, func(p api.DLPPattern) error {
		if !nameForm.MatchString(p.Name) || seen[p.Name] {
			return errors.New("name is missing, invalid or repeated")
		}
		seen[p.Name] = true
		if !slices.Contains(actions, p.Action) {
			return fmt.Errorf("action must be one of %s", strings.Join(actions, ", "))
		}
		re, err := regexp.Compile(p.Regex)
		if p.Regex == "" || len(p.Regex) > 4096 || err != nil {
			return errors.New("regex is missing, too long or does not compile")
		}
		if re.MatchString("") {
			return errors.New("regex matches the empty string")
		}
		return nil
	})
}

func checkModel(p string) error {
	if _, err := path.Match(p, ""); err != nil || !modelForm.MatchString(p) {
		return errors.New("invalid model pattern")
	}
	return nil
}

func checkEgress(r api.EgressRule) error {
	if err := checkHost(r.Host); err != nil {
		return err
	}
	for _, p := range r.Ports {
		if p < 1 || p > 65535 {
			return errors.New("port must be between 1 and 65535")
		}
	}
	if r.Purpose != "" && !slices.Contains(purposes, r.Purpose) {
		return fmt.Errorf("purpose must be one of %s", strings.Join(purposes, ", "))
	}
	return nil
}

// checkHost accepts a DNS name, "*." followed by at least two labels, or a
// canonical IP address.
func checkHost(host string) error {
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" || a.Is4In6() || a.String() != host {
			return errors.New("IP address must be in canonical form")
		}
		return nil
	}
	name, wild := strings.CutPrefix(host, "*.")
	labels := strings.Split(name, ".")
	if len(name) > 253 {
		return errors.New("host is too long")
	}
	for _, l := range labels {
		if !labelForm.MatchString(l) {
			return errors.New("host must be a DNS name without scheme, port or path; a wildcard is only valid as a leading \"*.\"")
		}
	}
	// Resolvers read names that end in a number as IPv4 addresses.
	if numeric.MatchString(labels[len(labels)-1]) {
		return errors.New("host looks like a partial or non-canonical IP address")
	}
	if wild && len(labels) < 2 {
		return errors.New("wildcard must cover at least a second-level domain")
	}
	return nil
}

type number interface {
	~int | ~int64 | ~float64
}

func between[T number](field string, v *T, lo, hi T) error {
	if v == nil || *v >= lo && *v <= hi { // NaN fails both comparisons
		return nil
	}
	return fmt.Errorf("%s is out of range", field)
}

func orUnlimited[T number](field string, v *T, hi T) error {
	if v != nil && *v == -1 {
		return nil
	}
	return between(field, v, 0, hi)
}

// Docker and tmpfs read zero CPU, memory, PID and size limits as unlimited, so
// those have a positive minimum. With zero agents a run would queue for ever.
func checkLimits(l *Limits, n *Network) error {
	const tib = 1 << 40
	return errors.Join(
		between("limits.max_agents", l.MaxAgents, 1, 1000),
		between("limits.duration", l.Duration, 0, Duration(30*24*time.Hour)),
		between("limits.attempts", l.Attempts, 0, 1000),
		between("limits.cpus", l.CPUs, 0.01, 1024),
		between("limits.memory", l.Memory, 6<<20, 64*tib),
		between("limits.pids", l.PIDs, 1, 1<<22),
		between("limits.workspace", l.Workspace, 1<<20, 64*tib),
		between("limits.min_free_disk", l.MinFreeDisk, 0, 1024*tib),
		between("network.max_bytes", n.MaxBytes, 0, 1024*tib),
		between("network.max_requests", n.MaxRequests, 0, 1e12),
		orUnlimited("limits.max_tokens", l.MaxTokens, 1e15),
		orUnlimited("limits.max_cost_usd", l.MaxCostUSD, 1e9),
	)
}

func checkGlob(p string) error {
	if p == "" || len(p) > 4096 || !utf8.ValidString(p) || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return errors.New("empty, too long or not printable")
	}
	for seg := range strings.SplitSeq(p, "/") {
		switch {
		case seg == "" || seg == "." || seg == "..":
			return errors.New("must be relative to the workspace, without empty, . or .. segments")
		case seg != "**" && strings.Contains(seg, "**"):
			return errors.New("** must be a whole path segment")
		}
		if _, err := path.Match(fold(seg), ""); err != nil {
			return errors.New("malformed glob")
		}
	}
	return nil
}

// fold maps every member of a Unicode simple case-folding orbit to one rune.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf {
			return unicode.ToLower(r)
		}
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return unicode.ToLower(least)
	}, s)
}

// MatchPath reports whether a workspace-relative path matches a glob, ignoring
// case. "**" matches any number of segments, including none; other
// metacharacters are those of path.Match and stay within a segment. A pattern
// without a slash matches any component of the path, so it also covers
// everything beneath a directory it names. A pattern whose last segment is
// literal covers everything beneath that path too. A malformed pattern matches
// nothing; Parse and Merge reject those.
func MatchPath(pattern, p string) bool {
	segs := strings.Split(strings.TrimPrefix(path.Clean("/"+fold(p)), "/"), "/")
	pats := strings.Split(fold(pattern), "/")
	last := pats[len(pats)-1]
	if len(pats) == 1 {
		if last == "**" {
			return true
		}
		return slices.ContainsFunc(segs, func(s string) bool { return matchSegment(last, s) })
	}
	if !strings.ContainsAny(last, `*?[\`) {
		pats = append(pats, "**")
	}
	// On a mismatch only the most recent "**" needs to absorb another segment.
	i, j, star, mark := 0, 0, -1, 0
	for j < len(segs) {
		switch {
		case i < len(pats) && pats[i] == "**":
			star, mark = i, j
			i++
		case i < len(pats) && matchSegment(pats[i], segs[j]):
			i++
			j++
		case star >= 0:
			mark++
			i, j = star+1, mark
		default:
			return false
		}
	}
	for i < len(pats) && pats[i] == "**" {
		i++
	}
	return i == len(pats)
}

func matchSegment(pattern, s string) bool {
	ok, err := path.Match(pattern, s)
	return err == nil && ok
}
