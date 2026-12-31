// Package dlp finds credentials, canaries and policy-defined patterns in
// outbound data. It is a pattern matcher: it recognises known shapes and known
// values, and a determined encoder can evade it. Findings never contain the
// matched value.
package dlp

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"

	"stairgate/internal/api"
)

type action uint8

const (
	off action = iota
	detect
	redact
	block
)

func (a action) String() string { return [...]string{"off", "detect", "redact", "block"}[a] }

func parseAction(field, s string) (action, error) {
	switch s {
	case "", "off":
		return off, nil
	case "detect":
		return detect, nil
	case "redact":
		return redact, nil
	case "block":
		return block, nil
	}
	return off, fmt.Errorf("dlp: %s: unknown action", field)
}

const (
	catCanary      = "canary"
	catExact       = "known_secret"
	catAWSSecret   = "aws_secret_key"
	catNPMRC       = "npmrc_token"
	catAssignment  = "credential_assignment"
	catURL         = "url_credentials"
	catJWT         = "jwt"
	catPrivateKey  = "private_key"
	catEntropy     = "high_entropy"
	markerPrefix   = "[REDACTED:"
	minLiteral     = 4 // shorter exact strings and canaries would match ordinary text
	minEncodedForm = 8
)

// Priorities decide which category names a merged finding of equal action.
const (
	prioEntropy = iota
	prioAssignment
	prioPattern
	prioFormat
	prioExact
	prioCanary
)

type pattern struct {
	cat string
	re  *regexp.Regexp
	act action
}

// Scanner is immutable after New and safe for concurrent use.
type Scanner struct {
	formats, entropy, canary action

	main       litSet // format prefixes and exact strings
	canaries   litSet // every encoded form, whitespace removed
	patterns   []pattern
	categories map[string]bool // names that make a marker genuine
}

// Result describes one scan. Data aliases the input unless something was redacted.
type Result struct {
	Findings []api.Finding
	Blocked  bool
	Data     []byte
}

var patternName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// New compiles a scanner. Empty exact strings are skipped; ones too short to
// match safely are an error, reported without the value.
func New(cfg api.DLP, exact []string) (*Scanner, error) {
	s := &Scanner{categories: map[string]bool{
		catCanary: true, catExact: true, catAWSSecret: true, catNPMRC: true, catAssignment: true,
		catURL: true, catJWT: true, catPrivateKey: true, catEntropy: true,
	}}
	var err error
	if s.formats, err = parseAction("formats", cfg.Formats); err != nil {
		return nil, err
	}
	if s.entropy, err = parseAction("entropy", cfg.Entropy); err != nil {
		return nil, err
	}
	if s.canary, err = parseAction("canary", cfg.Canary); err != nil {
		return nil, err
	}
	for i := range formatRules {
		s.categories[formatRules[i].cat] = true
		s.main.add(formatRules[i].prefix, i)
	}
	for _, e := range exact {
		if e == "" {
			continue
		}
		if len(e) < minLiteral {
			return nil, errors.New("dlp: an exact secret is too short to match safely")
		}
		s.main.add(e, ruleExact)
		if q, err := jsontext.AppendQuote(nil, e); err == nil && string(q[1:len(q)-1]) != e {
			s.main.add(string(q[1:len(q)-1]), ruleExact) // escaped inside serialised text
		}
	}
	for _, c := range cfg.Canaries {
		if c == "" {
			continue
		}
		if len(stripSpace(nil, []byte(c))) < minLiteral {
			return nil, errors.New("dlp: a canary is too short to match safely")
		}
		for _, form := range canaryForms(c) {
			s.canaries.add(form, ruleExact)
		}
	}
	for _, p := range cfg.Patterns {
		if !patternName.MatchString(p.Name) {
			return nil, errors.New("dlp: invalid pattern name")
		}
		act, err := parseAction("pattern "+p.Name, p.Action)
		if err != nil {
			return nil, err
		}
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, fmt.Errorf("dlp: pattern %s does not compile", p.Name)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("dlp: pattern %s matches the empty string", p.Name)
		}
		cat := "pattern:" + p.Name
		s.categories[cat] = true
		s.patterns = append(s.patterns, pattern{cat, re, act})
	}
	return s, nil
}

// Scan applies the configured actions to data treated as plain text.
func (s *Scanner) Scan(surface string, data []byte) Result {
	hits := s.find(data, nil, modeScan)
	res := Result{Data: data}
	var edits []edit
	for _, h := range hits {
		res.note(surface, h.start, h)
		if h.act >= redact {
			edits = append(edits, edit{h.start, h.end, marker(h.cat)})
		}
	}
	res.Data = applyEdits(data, edits)
	return res
}

// Scrub redacts every finding whatever its action. It repeats until nothing is
// left to redact, which is what makes it idempotent. JSON, including JSON
// lines, is scrubbed value by value and stays valid.
func (s *Scanner) Scrub(data []byte) []byte {
	for range 8 {
		next, ok := data, false
		if t := bytes.TrimLeft(data, " \t\r\n"); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
			res, err := s.scanJSON("", data, modeScrub, false)
			next, ok = res.Data, err == nil
			if ok && len(res.Findings) == 0 {
				return data
			}
		}
		if !ok {
			hits := s.find(data, nil, modeScrub)
			if len(hits) == 0 {
				return data
			}
			edits := make([]edit, len(hits))
			for i, h := range hits {
				edits[i] = edit{h.start, h.end, marker(h.cat)}
			}
			next = applyEdits(data, edits)
		}
		data = next
	}
	return data
}

func (r *Result) note(surface string, off int, h hit) {
	r.Findings = append(r.Findings, api.Finding{
		Category: h.cat, Location: surface + "@" + strconv.Itoa(off), Action: h.act.String(),
	})
	r.Blocked = r.Blocked || h.act == block
}

type edit struct {
	start, end int
	text       string
}

func marker(cat string) string { return markerPrefix + cat + "]" }

// applyEdits needs disjoint edits in ascending order.
func applyEdits(data []byte, edits []edit) []byte {
	if len(edits) == 0 {
		return data
	}
	size := len(data)
	for _, e := range edits {
		size += len(e.text) - (e.end - e.start)
	}
	out := make([]byte, 0, size)
	at := 0
	for _, e := range edits {
		out = append(append(out, data[at:e.start]...), e.text...)
		at = e.end
	}
	return append(out, data[at:]...)
}

type hit struct {
	start, end int
	cat        string
	act        action
	prio       uint8
}

type mode uint8

const (
	modeScan   mode = iota
	modeScrub       // everything on, everything redacted
	modeOpaque      // provider-signed or binary data: nothing that random base64 resembles
)

// find returns disjoint hits in ascending order. key is the JSON member name
// that holds b, if any.
func (s *Scanner) find(b, key []byte, m mode) []hit {
	if len(b) < minLiteral {
		return nil
	}
	formats, entropy, canary := s.formats, s.entropy, s.canary
	if m == modeScrub {
		formats, entropy, canary = redact, redact, redact
	}
	var hits []hit
	if formats != off {
		hits = s.findLiterals(b, formats, hits)
		if m != modeOpaque {
			hits = findAssignments(b, key, formats, hits)
		}
	}
	if canary != off && len(s.canaries.lits) > 0 {
		hits = s.findCanaries(b, canary, hits)
	}
	if entropy != off && m != modeOpaque {
		hits = findEntropy(b, entropy, hits)
	}
	for _, p := range s.patterns {
		act := p.act
		if m == modeScrub {
			act = redact
		}
		if act == off {
			continue
		}
		for _, loc := range p.re.FindAllIndex(b, -1) {
			if loc[1] > loc[0] {
				hits = append(hits, hit{loc[0], loc[1], p.cat, act, prioPattern})
			}
		}
	}
	if len(hits) == 0 {
		return nil
	}
	if bytes.Contains(b, []byte(markerPrefix)) {
		hits = s.dropMarked(b, hits)
	}
	return merge(hits)
}

func merge(hits []hit) []hit {
	slices.SortFunc(hits, func(a, b hit) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end))
	})
	out := hits[:0]
	for _, h := range hits {
		if n := len(out); n > 0 && h.start < out[n-1].end {
			last := &out[n-1]
			last.end = max(last.end, h.end)
			if h.act > last.act || h.act == last.act && h.prio > last.prio {
				last.cat, last.act, last.prio = h.cat, h.act, h.prio
			}
			continue
		}
		out = append(out, h)
	}
	return out
}

// dropMarked removes hits that lie wholly inside a marker we could have
// written. Markers with any other name are ordinary text, so wrapping a secret
// in one hides nothing.
func (s *Scanner) dropMarked(b []byte, hits []hit) []hit {
	var spans [][2]int
	for at := 0; ; {
		i := bytes.Index(b[at:], []byte(markerPrefix))
		if i < 0 {
			break
		}
		start := at + i
		name := start + len(markerPrefix)
		window := b[name:min(len(b), name+80)]
		n := bytes.IndexByte(window, ']')
		at = name
		if n > 0 && s.categories[string(window[:n])] {
			at = name + n + 1
			spans = append(spans, [2]int{start, at})
		}
	}
	return slices.DeleteFunc(hits, func(h hit) bool {
		i, found := slices.BinarySearchFunc(spans, h.start, func(sp [2]int, p int) int { return cmp.Compare(sp[0], p) })
		if !found {
			i--
		}
		return i >= 0 && h.end <= spans[i][1]
	})
}
