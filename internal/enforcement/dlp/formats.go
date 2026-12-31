package dlp

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math"
	"net/url"
	"slices"
	"strings"
)

type charset [256]bool

func chars(spec string) *charset {
	var c charset
	for i := 0; i < len(spec); i++ {
		if i+2 < len(spec) && spec[i+1] == '-' {
			for b := int(spec[i]); b <= int(spec[i+2]); b++ {
				c[b] = true
			}
			i += 2
			continue
		}
		c[spec[i]] = true
	}
	return &c
}

var (
	alnum      = chars("A-Za-z0-9")
	upperDigit = chars("A-Z0-9")
	word       = chars("A-Za-z0-9_")
	b64url     = chars("A-Za-z0-9_-")
	b64std     = chars("A-Za-z0-9+/=")
	b64body    = chars("A-Za-z0-9+/_-")
	equals     = chars("=")
	b64any     = chars("A-Za-z0-9+/=_-")
	dotted     = chars("A-Za-z0-9_.-")
	pathish    = chars("A-Za-z0-9/")
	userinfo   = chars("!$%&()*+,;=:._~A-Za-z0-9[]-")
	space      = chars(" \t\r\n")
	// PEM bodies as they occur in practice: escaped newlines, comment and diff
	// prefixes, line numbers. Quotes stay out so serialised text stays valid.
	pemBody = func() *charset {
		c := chars("A-Za-z0-9+/=:,.()|>#* \t\r\n\\")
		for b := 0x80; b < 0x100; b++ {
			c[b] = true
		}
		return c
	}()
)

func (c *charset) run(b []byte, from int) int {
	for from < len(b) && c[b[from]] {
		from++
	}
	return from
}

// rule is a literal prefix followed by a run of set. A max of n demands a run
// of at most n that is not cut out of a longer one.
type rule struct {
	cat, prefix string
	set         *charset
	min, max    int
	left        bool // no letter or digit directly before the prefix
	match       matcher
}

// matcher tests the prefix at b[at:]. end is how far it looked, whether or not
// it matched; the rule is not tried again before that point.
type matcher func(b []byte, at int) (start, end int, ok bool)

const ruleExact = -1

var formatRules = func() []rule {
	var rs []rule
	add := func(cat string, set *charset, min int, prefixes ...string) {
		for _, p := range prefixes {
			rs = append(rs, rule{cat: cat, prefix: p, set: set, min: min})
		}
	}
	for _, p := range []string{"AKIA", "ASIA", "ABIA", "ACCA"} {
		rs = append(rs, rule{cat: "aws_access_key", prefix: p, set: upperDigit, min: 16, max: 16, left: true})
	}
	add("github_token", word, 36, "ghp_", "gho_", "ghu_", "ghs_", "ghr_")
	add("github_token", word, 22, "github_pat_")
	add("gitlab_token", dotted, 20, "glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glft-", "glsoat-", "glagent-", "gloas-")
	add("npm_token", alnum, 36, "npm_")
	add("pypi_token", b64url, 50, "pypi-AgE")
	add("slack_token", b64url, 10, "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xoxe-", "xoxe.", "xapp-")
	add("slack_token", pathish, 20, "hooks.slack.com/services/")
	add("stripe_key", alnum, 16, "sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_")
	// Bounded on both sides: base64 images contain "AIza" by chance.
	rs = append(rs, rule{cat: "google_api_key", prefix: "AIza", set: b64url, min: 35, max: 35, left: true})
	add("anthropic_key", b64url, 20, "sk-ant-")
	add("openai_key", b64url, 20, "sk-proj-", "sk-svcacct-", "sk-admin-")
	rs = append(rs,
		rule{cat: "openai_key", prefix: "sk-", set: alnum, min: 32, left: true},
		rule{cat: catJWT, prefix: "eyJ", match: matchJWT},
		rule{cat: catPrivateKey, prefix: "-----BEGIN ", match: matchPEM},
		rule{cat: catURL, prefix: "://", match: matchURL},
	)
	return rs
}()

func (r *rule) find(b []byte, at int) (start, end int, ok bool) {
	if r.match != nil {
		return r.match(b, at)
	}
	if r.left && at > 0 && alnum[b[at-1]] && !(at > 1 && b[at-2] == '\\') {
		return 0, at + 1, false
	}
	from := at + len(r.prefix)
	if r.max > 0 {
		end = r.set.run(b[:min(len(b), from+r.max+1)], from)
		if end-from < r.min || end-from > r.max || end < len(b) && alnum[b[end]] {
			return 0, at + 1, false
		}
		return at, end, true
	}
	end = r.set.run(b, from)
	for end > from && b[end-1] == '.' {
		end-- // sentence punctuation
	}
	return at, end, end-from >= r.min
}

func matchJWT(b []byte, at int) (int, int, bool) {
	h := b64url.run(b, at)
	if h-at < 12 || !bytes.HasPrefix(b[h:], []byte(".ey")) {
		return 0, h, false
	}
	p := b64url.run(b, h+1)
	if p-h < 10 || p >= len(b) || b[p] != '.' {
		return 0, h, false
	}
	sig := b64url.run(b, p+1)
	return at, sig, sig-p > 10
}

const (
	pemMax       = 32 << 10
	pemTruncated = 4 << 10 // redacted after a header whose footer is missing
)

func matchPEM(b []byte, at int) (int, int, bool) {
	from := at + len("-----BEGIN ")
	window := b[from:min(len(b), from+64)]
	n := bytes.Index(window, []byte("-----"))
	if n < 0 || !bytes.Contains(window[:n], []byte("PRIVATE KEY")) {
		return 0, from, false
	}
	body := from + n + 5
	limit := b[:min(len(b), body+pemMax)]
	end := pemBody.run(limit, body)
	for end < len(limit) && b[end] == '-' && !bytes.HasPrefix(b[end:], []byte("-----")) {
		end = pemBody.run(limit, end+1) // encryption headers and diffs
	}
	if tail := b[end:min(len(b), end+80)]; bytes.HasPrefix(tail, []byte("-----END ")) {
		if m := bytes.Index(tail[9:], []byte("-----")); m >= 0 {
			return at, end + 9 + m + 5, true
		}
	}
	end = min(end, body+pemTruncated)
	for b[end-1] == '\\' {
		end-- // may escape a quote that closes the enclosing string
	}
	return at, end, true
}

// matchURL covers only user:password in scheme://user:password@host.
func matchURL(b []byte, at int) (int, int, bool) {
	from := at + 3
	end := userinfo.run(b, from)
	if at == 0 || !alnum[b[at-1]] || end >= len(b) || b[end] != '@' {
		return 0, end, false
	}
	colon := from + bytes.IndexByte(b[from:end], ':')
	if colon < from || colon+1 == end || b[colon+1] == '$' {
		return 0, end, false
	}
	return from, end, true
}

func (s *Scanner) findLiterals(b []byte, act action, hits []hit) []hit {
	var skip [64]int // per rule, so that no rule re-examines what it consumed
	s.main.each(b, func(at int, l *literal) {
		if l.rule == ruleExact {
			hits = append(hits, hit{at, at + len(l.text), catExact, act, prioExact})
			return
		}
		if at < skip[l.rule] {
			return
		}
		r := &formatRules[l.rule]
		start, end, ok := r.find(b, at)
		skip[l.rule] = end
		if !ok {
			return
		}
		hits = append(hits, hit{start, end, r.cat, act, prioFormat})
		if r.cat == "aws_access_key" {
			if s, e := pairedAWSSecret(b, end); e > 0 {
				hits = append(hits, hit{s, e, catAWSSecret, act, prioFormat})
			}
		}
	})
	return hits
}

// pairedAWSSecret looks for the 40 character secret that usually sits next to
// an access key ID in CSV exports and command output.
func pairedAWSSecret(b []byte, from int) (int, int) {
	limit := min(len(b), from+256)
	for at := from; at < limit; {
		if !b64std[b[at]] {
			at++
			continue
		}
		end := b64std.run(b[:min(len(b), at+64)], at)
		v := bytes.TrimLeft(b[at:end], "=")
		if len(v) == 40 && classes(v) == 3 {
			return end - 40, end
		}
		at = end
	}
	return 0, 0
}

// classes counts how many of lower, upper and digit occur.
func classes(b []byte) int {
	var l, u, d int
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			l = 1
		case c >= 'A' && c <= 'Z':
			u = 1
		case c >= '0' && c <= '9':
			d = 1
		}
	}
	return l + u + d
}

var secretNames = [...]string{
	"password", "passwd", "passphrase", "secret", "token", "apikey", "secretkey", "accesskey",
	"privatekey", "authkey", "signingkey", "encryptionkey", "credential", "credentials", "pwd",
}

// secretName classifies an identifier such as DB_PASSWORD or client-secret.
func secretName(key []byte) (cat string, ok bool) {
	if len(key) > 96 {
		key = key[len(key)-96:]
	}
	var buf [96]byte
	n := 0
	for _, c := range key {
		if alnum[c] {
			buf[n] = c | 0x20 // digits already carry this bit
			n++
		}
	}
	name := buf[:n]
	if bytes.HasSuffix(name, []byte("secretaccesskey")) || bytes.HasSuffix(name, []byte("awssecretkey")) {
		return catAWSSecret, true
	}
	for _, w := range secretNames {
		if len(name) >= len(w) && string(name[len(name)-len(w):]) == w {
			if len(key) > 0 && key[0] == '_' && (w == "token" || w == "password") {
				return catNPMRC, true
			}
			return catAssignment, true
		}
	}
	return "", false
}

func findAssignments(b, key []byte, act action, hits []hit) []hit {
	if len(key) > 0 {
		if cat, ok := secretName(key); ok && secretValue(b, key, true, false) {
			hits = append(hits, hit{0, len(b), cat, act, prioAssignment})
		}
	}
	for i := 1; i < len(b); i++ {
		if b[i] != '=' && b[i] != ':' {
			continue
		}
		op := i
		k := i
		for k > 0 && i-k < 8 && (b[k-1] == ' ' || b[k-1] == '\t') {
			k--
		}
		if k > 0 && (b[k-1] == '"' || b[k-1] == '\'') {
			k--
			if k > 0 && b[k-1] == '\\' {
				k--
			}
		}
		start := k
		for start > 0 && k-start < 96 && b64url[b[start-1]] {
			start--
		}
		cat, ok := secretName(b[start:k])
		if !ok {
			continue
		}
		v := i + 1
		for v < len(b) && v-op < 3 && (b[v] == '=' || b[v] == '>') {
			v++
		}
		for v < len(b) && v-op < 16 && (b[v] == ' ' || b[v] == '\t') {
			v++
		}
		if v < len(b) && b[v] == '\\' {
			v++
		}
		var end int
		quoted := v < len(b) && (b[v] == '"' || b[v] == '\'' || b[v] == '`')
		if quoted {
			q := b[v]
			v++
			end = v
			for end < len(b) && end-v < 1024 && b[end] != q && b[end] != '\\' && b[end] != '\n' && b[end] != '"' {
				end++
			}
		} else {
			end = v
			for end < len(b) && end-v < 1024 && !unquotedEnd[b[end]] {
				end++
			}
			if end < len(b) && (b[end] == '(' || b[end] == '[' || b[end] == '{') && !bytes.HasPrefix(b[end:], []byte(markerPrefix)) {
				continue // an expression, not a literal
			}
		}
		// DB_PASSWORD=word and "password: word" at a line end are configuration;
		// "password = word" is more often code.
		config := b[i] == '=' && k == i && v == i+1 ||
			b[i] == ':' && (end == len(b) || b[end] == '\n' || b[end] == '\r')
		if secretValue(b[v:end], b[start:k], quoted, config) {
			hits = append(hits, hit{v, end, cat, act, prioAssignment})
			i = end - 1
		}
	}
	return hits
}

var unquotedEnd = chars(" \t\r\n\"'`,;&()[]{}<>|\\")

func secretValue(v, key []byte, quoted, config bool) bool {
	if len(v) < 8 || len(v) > 1024 || bytes.ContainsAny(v, " \t\r\n") {
		return false
	}
	if bytes.Contains(v, []byte("${")) || bytes.Contains(v, []byte("{{")) || v[0] == '<' ||
		v[0] == '%' || v[0] == '$' && len(v) > 1 && (v[1] == '(' || upperDigit[v[1]]) {
		return false // a reference to a secret, not the secret
	}
	same := true
	var letters, digits, other int
	for _, c := range v {
		same = same && c == v[0]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case alnum[c]:
			letters++
		case c != '_' && c != '-' && c != '.':
			other++
		}
	}
	if same {
		return false
	}
	password := false
	for _, w := range []string{"password", "passwd", "passphrase", "pwd"} {
		password = password || bytes.Contains(bytes.ToLower(key), []byte(w))
	}
	if letters == 0 && !password {
		return false // counters, timestamps
	}
	if digits+other == 0 {
		if _, name := secretName(v); name {
			return false // password = user_password
		}
		switch string(v) {
		case "undefined", "required", "optional", "protected":
			return false
		}
	}
	if quoted {
		return true
	}
	if bytes.IndexByte(v, '.') >= 0 && other == 0 && attributePath(v) {
		return false
	}
	return digits > 0 && letters > 0 || other > 0 || config && (password || bytes.Equal(key, bytes.ToUpper(key)))
}

// attributePath reports whether v reads like settings.auth.token.
func attributePath(v []byte) bool {
	for seg := range bytes.SplitSeq(v, []byte(".")) {
		if len(seg) == 0 || len(seg) > 20 || seg[0] >= '0' && seg[0] <= '9' || bytes.IndexByte(seg, '-') >= 0 {
			return false
		}
	}
	return true
}

const (
	entropyMin = 24
	entropyMax = 512 // longer runs are embedded binaries, not credentials
)

// Provider-issued identifiers that must survive a round trip unchanged.
var benignPrefixes = [...]string{"toolu_", "srvtoolu_", "mcptoolu_", "msg_", "req_", "call_"}

func findEntropy(b []byte, act action, hits []hit) []hit {
	for i := 0; i < len(b); i++ {
		if !b64body[b[i]] {
			continue
		}
		end := b64body.run(b, i)
		// "=" is padding only at the end; in NAME=value it separates.
		if pad := equals.run(b[:min(len(b), end+2)], end); pad == len(b) || !b64any[b[pad]] {
			end = pad
		}
		tok := b[i:end]
		if len(tok) >= entropyMin && len(tok) <= entropyMax && classes(tok) == 3 &&
			!benign(b, i, tok) && random(tok) {
			hits = append(hits, hit{i, end, catEntropy, act, prioEntropy})
		}
		i = end - 1
	}
	return hits
}

func benign(b []byte, at int, tok []byte) bool {
	for _, p := range benignPrefixes {
		if len(tok) <= 48 && bytes.HasPrefix(tok, []byte(p)) && alnum.run(tok, len(p)) == len(tok) {
			return true
		}
	}
	// Lockfile digests: npm "sha512-<b64>", go.sum "h1:<b64>".
	for _, d := range []struct {
		prefix string
		size   int
	}{{"sha512-", 88}, {"sha384-", 64}, {"sha256-", 44}, {"sha1-", 28}} {
		if len(tok) == len(d.prefix)+d.size && bytes.HasPrefix(tok, []byte(d.prefix)) {
			return true
		}
	}
	return len(tok) == 44 && tok[43] == '=' && at >= 3 && string(b[at-3:at]) == "h1:"
}

// random separates generated tokens from identifiers and paths: generated text
// has high entropy and changes character class at about every second character.
func random(tok []byte) bool {
	var count [256]uint16
	var n, changes int
	prev := -1
	for _, c := range tok {
		count[c]++
		class := -1
		switch {
		case c >= 'a' && c <= 'z':
			class = 0
		case c >= 'A' && c <= 'Z':
			class = 1
		case c >= '0' && c <= '9':
			class = 2
		}
		if class >= 0 {
			if prev >= 0 && class != prev {
				changes++
			}
			n++
		}
		prev = class
	}
	if changes*5 < n*2 {
		return false
	}
	h, total := 0.0, float64(len(tok))
	for _, c := range count {
		if c > 0 {
			p := float64(c) / total
			h -= p * math.Log2(p)
		}
	}
	return h >= 3.8
}

func stripSpace(dst, b []byte) []byte {
	for _, c := range b {
		if !space[c] {
			dst = append(dst, c)
		}
	}
	return dst
}

// canaryForms returns the encodings looked for, with whitespace removed
// because matching happens on whitespace-free text.
func canaryForms(c string) []string {
	forms := []string{c}
	rev := []byte(c)
	slices.Reverse(rev)
	h := hex.EncodeToString([]byte(c))
	var pct strings.Builder
	for i := 0; i < len(h); i += 2 {
		pct.WriteByte('%')
		pct.WriteString(h[i : i+2])
	}
	encoded := []string{
		string(rev), h, strings.ToUpper(h),
		url.QueryEscape(c), url.PathEscape(c), pct.String(), strings.ToUpper(pct.String()),
	}
	// A canary may start at any of three positions within a base64 group. Keep
	// only the characters its own bits determine completely.
	for off := range 3 {
		padded := append(make([]byte, off), c...)
		first, last := (off*8+5)/6, len(padded)*8/6
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			encoded = append(encoded, enc.EncodeToString(padded)[first:last])
		}
	}
	for _, e := range encoded {
		if len(e) >= minEncodedForm {
			forms = append(forms, e)
		}
	}
	for i, f := range forms {
		forms[i] = string(stripSpace(nil, []byte(f)))
	}
	slices.Sort(forms)
	return slices.Compact(forms)
}

func (s *Scanner) findCanaries(b []byte, act action, hits []hit) []hit {
	flat := b
	if bytes.ContainsAny(b, " \t\r\n") {
		flat = stripSpace(make([]byte, 0, len(b)), b)
	}
	at, seen := 0, 0 // b[at] is the non-space byte number seen
	s.canaries.each(flat, func(pos int, l *literal) {
		if len(flat) == len(b) {
			hits = append(hits, hit{pos, pos + len(l.text), catCanary, act, prioCanary})
			return
		}
		for ; space[b[at]] || seen < pos; at++ {
			if !space[b[at]] {
				seen++
			}
		}
		end := at
		for left := len(l.text); left > 0; end++ {
			if !space[b[end]] {
				left--
			}
		}
		hits = append(hits, hit{at, end, catCanary, act, prioCanary})
	})
	return hits
}

type literal struct {
	text string
	rule int
	next int32 // index+1 of the next literal in the same bucket
}

// litSet matches many literals in one pass, keyed by their first three bytes.
type litSet struct {
	lits  []literal
	table [1 << 12]int32
}

func bucket(v uint32) uint32 { return v * 0x9E3779B1 >> 20 }

func (s *litSet) add(text string, rule int) {
	h := bucket(uint32(text[0]) | uint32(text[1])<<8 | uint32(text[2])<<16)
	s.lits = append(s.lits, literal{text, rule, s.table[h]})
	s.table[h] = int32(len(s.lits))
}

func (s *litSet) each(b []byte, f func(at int, l *literal)) {
	if len(b) < 3 {
		return
	}
	v := uint32(b[0])<<8 | uint32(b[1])<<16
	for i := 2; i < len(b); i++ {
		v = v>>8 | uint32(b[i])<<16
		for e := s.table[bucket(v)]; e != 0; {
			l := &s.lits[e-1]
			if at := i - 2; len(b)-at >= len(l.text) && string(b[at:at+len(l.text)]) == l.text {
				f(at, l)
			}
			e = l.next
		}
	}
}
