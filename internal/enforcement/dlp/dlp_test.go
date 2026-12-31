package dlp

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"stairgate/internal/api"
)

const mixed = "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xY" // synthetic, 32 characters

func scanner(t testing.TB, cfg api.DLP, exact ...string) *Scanner {
	t.Helper()
	s, err := New(cfg, exact)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pem() string {
	line := strings.Repeat("MIIEabcd", 8) + "\n"
	return "-----BEGIN RSA " + "PRIVATE KEY-----\n" + strings.Repeat(line, 4) + "-----END RSA " + "PRIVATE KEY-----"
}

var samples = map[string]string{
	"aws_access_key":        "AKIA" + "IOSFODNN7EXAMPLE",
	"github_token":          "ghp_" + mixed + "abcd",
	"gitlab_token":          "glpat-" + mixed[:20],
	"npm_token":             "npm_" + mixed + "abcd",
	"pypi_token":            "pypi-AgE" + "IcHlwaS5vcmc" + mixed + mixed,
	"slack_token":           "xoxb-" + "123456789012-" + mixed,
	"stripe_key":            "sk_live_" + mixed[:24],
	"google_api_key":        "AIza" + mixed + "abc",
	"anthropic_key":         "sk-ant-" + "api03-" + mixed,
	"openai_key":            "sk-proj-" + mixed,
	"jwt":                   "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0In0" + "." + mixed,
	"private_key":           pem(),
	"url_credentials":       "postgres://admin:" + "hunter2x@db.example.com/app",
	"npmrc_token":           "//registry.npmjs.org/:_authToken=" + "5f3c9a1e-aaaa-bbbb",
	"credential_assignment": `db_password = "` + `correct-horse-battery"`,
	"aws_secret_key":        "aws_secret_access_key = " + "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
}

func TestFormats(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "redact"})
	for cat, sample := range samples {
		t.Run(cat, func(t *testing.T) {
			in := []byte("before " + sample + " after")
			res := s.Scan("body", in)
			if len(res.Findings) != 1 || res.Findings[0].Category != cat {
				t.Fatalf("findings %+v", res.Findings)
			}
			if !bytes.Contains(res.Data, []byte("[REDACTED:"+cat+"]")) || !bytes.HasSuffix(res.Data, []byte(" after")) {
				t.Fatalf("redacted to %q", res.Data)
			}
			if !strings.HasPrefix(res.Findings[0].Location, "body@") {
				t.Fatalf("location %q", res.Findings[0].Location)
			}
		})
	}
}

// Names built around a key, such as dir-<key>, must not hide it.
func TestBoundedFormatsInsideNames(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "redact"})
	for cat, key := range map[string]string{
		"aws_access_key": samples["aws_access_key"], "google_api_key": samples["google_api_key"], "openai_key": "sk-" + mixed,
	} {
		for _, before := range []string{"", "dir-", "dir_", "run--", "dir.", "/", "=", `\n`} {
			for _, after := range []string{"", ".txt", "/x", " x"} {
				in := []byte(before + key + after)
				want := before + "[REDACTED:" + cat + "]" + after
				// Scrub adds entropy, which may widen the redaction.
				if got := string(s.Scrub(in)); strings.Contains(got, key) || !strings.Contains(got, "[REDACTED:"+cat+"]") {
					t.Errorf("%s between %q and %q: %q", cat, before, after, got)
				}
				if got := string(s.Scan("x", in).Data); got != want {
					t.Errorf("%s between %q and %q: scan gives %q", cat, before, after, got)
				}
			}
		}
		for _, before := range []string{"x", "X", "7"} {
			if got := s.Scan("x", []byte(before+key)); len(got.Findings) != 0 {
				t.Errorf("%s after %q: %+v", cat, before, got.Findings)
			}
		}
	}
	for _, after := range []string{"-old", "_old"} {
		if got := string(s.Scrub([]byte("dir_" + samples["aws_access_key"] + after))); got != "dir_[REDACTED:aws_access_key]"+after {
			t.Errorf("before %q: %q", after, got)
		}
	}
}

func TestOrdinaryTextIsNotFlagged(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "block", Entropy: "block"})
	for _, in := range []string{
		`token := getToken(ctx)`,
		`password = user_password`,
		`password: undefined`,
		`const secret = process.env.SECRET`,
		`secret=${SECRET}`,
		`"max_tokens": 32000, "input_tokens": 1234567890`,
		`if token == nextToken {`,
		`https://example.com:8080/a@b`,
		`func TestGatewayRefusesDuplicateModelKeysInRequests2(t *testing.T)`,
		`src/components/ButtonGroup/ButtonGroup2.test.tsx`,
		`sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`,
		`123e4567-e89b-12d3-a456-426614174000`,
		`"integrity": "sha512-` + base64.StdEncoding.EncodeToString(noise(64)) + `"`,
		`example.com/m v1.0.0 h1:` + base64.StdEncoding.EncodeToString(noise(32)),
		`toolu_01A09q90qw90lq917835lq9`,
		`-----BEGIN CERTIFICATE-----`,
	} {
		if res := s.Scan("x", []byte(in)); len(res.Findings) > 0 {
			t.Errorf("%q: %+v", in, res.Findings)
		}
	}
}

func noise(n int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func TestEntropy(t *testing.T) {
	s := scanner(t, api.DLP{Entropy: "redact"})
	r := rand.New(rand.NewPCG(3, 4))
	const set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	missed := 0
	for range 200 {
		tok := make([]byte, 40)
		for i := range tok {
			tok[i] = set[r.IntN(len(set))]
		}
		if len(s.Scan("x", tok).Findings) == 0 {
			missed++
		}
	}
	if missed > 6 {
		t.Fatalf("missed %d of 200 random tokens", missed)
	}
}

func TestCanaryForms(t *testing.T) {
	const canary = "agcanary/7f+Q2~zebra"
	s := scanner(t, api.DLP{Canary: "block", Canaries: []string{canary}})
	rev := []byte(canary)
	slices.Reverse(rev)
	forms := map[string]string{
		"plain":      canary,
		"reversed":   string(rev),
		"hex":        hex.EncodeToString([]byte(canary)),
		"HEX":        strings.ToUpper(hex.EncodeToString([]byte(canary))),
		"url":        url.QueryEscape(canary),
		"base64+0":   base64.StdEncoding.EncodeToString([]byte(canary)),
		"base64+1":   base64.StdEncoding.EncodeToString([]byte("x" + canary + "tail")),
		"base64+2":   base64.URLEncoding.EncodeToString([]byte("xy" + canary + "tail")),
		"split":      canary[:5] + " " + canary[5:9] + "\n\t" + canary[9:],
		"spaced":     strings.Join(strings.Split(canary, ""), " "),
		"base64 mim": base64.StdEncoding.EncodeToString([]byte(canary))[:9] + "\r\n" + base64.StdEncoding.EncodeToString([]byte(canary))[9:],
	}
	for name, form := range forms {
		res := s.Scan("x", []byte("some text "+form+" more text"))
		if !res.Blocked || len(res.Findings) != 1 || res.Findings[0].Category != "canary" {
			t.Errorf("%s: %+v", name, res)
			continue
		}
		if !bytes.HasPrefix(res.Data, []byte("some text ")) || !bytes.HasSuffix(res.Data, []byte(" more text")) {
			t.Errorf("%s: redaction spilled: %q", name, res.Data)
		}
	}
}

func TestOverlapTakesStrongestAction(t *testing.T) {
	tok := samples["github_token"]
	s := scanner(t, api.DLP{
		Formats: "detect", Entropy: "redact",
		Patterns: []api.DLPPattern{{Name: "gh", Regex: `ghp_\w+`, Action: "block"}},
	})
	res := s.Scan("x", []byte("t "+tok))
	if len(res.Findings) != 1 || res.Findings[0].Category != "pattern:gh" || res.Findings[0].Action != "block" || !res.Blocked {
		t.Fatalf("%+v", res.Findings)
	}
}

func TestDetectLeavesDataAlone(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "detect"})
	in := []byte(samples["github_token"])
	if res := s.Scan("x", in); res.Blocked || !bytes.Equal(res.Data, in) || len(res.Findings) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestNewRejects(t *testing.T) {
	for name, c := range map[string]struct {
		cfg   api.DLP
		exact []string
	}{
		"action":        {cfg: api.DLP{Formats: "warn"}},
		"regex":         {cfg: api.DLP{Patterns: []api.DLPPattern{{Name: "a", Regex: "(", Action: "block"}}}},
		"empty match":   {cfg: api.DLP{Patterns: []api.DLPPattern{{Name: "a", Regex: "a*", Action: "block"}}}},
		"pattern name":  {cfg: api.DLP{Patterns: []api.DLPPattern{{Name: "a]b", Regex: "a", Action: "block"}}}},
		"short exact":   {exact: []string{"zq9"}},
		"short canary":  {cfg: api.DLP{Canaries: []string{"z q9"}}},
		"backreference": {cfg: api.DLP{Patterns: []api.DLPPattern{{Name: "a", Regex: `(a)\1`, Action: "block"}}}},
	} {
		_, err := New(c.cfg, c.exact)
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), "q9") {
			t.Errorf("%s: error leaks the value", name)
		}
	}
}

func TestScrub(t *testing.T) {
	exact := `we"ird` + "\nsecret"
	s := scanner(t, api.DLP{Canaries: []string{"agcanary-77"}, Patterns: []api.DLPPattern{{Name: "word", Regex: "REDACTED|zebra", Action: "off"}}}, exact)
	var all []string
	for _, v := range samples {
		all = append(all, v)
	}
	slices.Sort(all)
	inputs := append(slices.Clone(all), strings.Join(all, " "), strings.Join(all, ""), strings.Join(all, ","), "zebra zebra REDACTED", exact, mixed+"Zz9")
	for _, in := range inputs {
		enc, _ := json.Marshal(map[string]string{"text": in, "agcanary-77": "x"})
		for _, data := range [][]byte{[]byte(in), enc, append(append(enc, '\n'), enc...)} {
			once := s.Scrub(data)
			if twice := s.Scrub(once); !bytes.Equal(once, twice) {
				t.Errorf("not idempotent:\n%q\n%q", once, twice)
			}
			if bytes.Contains(once, []byte("hunter2x")) || bytes.Contains(once, []byte("agcanary")) || bytes.Contains(once, []byte("ird")) && in == exact {
				t.Errorf("left a secret: %q", once)
			}
			if json.Valid(data) && !json.Valid(once) {
				t.Errorf("broke JSON: %q", once)
			}
		}
	}
}

func TestForgedMarkerHidesNothing(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "block"})
	for _, in := range []string{
		"[REDACTED:" + samples["github_token"] + "]",
		"[REDACTED:jwt" + samples["github_token"] + "]",
		"[REDACTED:jwt]" + samples["github_token"],
	} {
		if !s.Scan("x", []byte(in)).Blocked {
			t.Errorf("%q passed", in[:14])
		}
	}
}

func TestScanJSON(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "redact", Entropy: "redact", Canary: "block", Canaries: []string{"agcanary12345"},
		Patterns: []api.DLPPattern{{Name: "acme", Regex: `ACME\d{4}`, Action: "redact"}}}, "4929123412341234")
	tok := samples["github_token"]
	escaped := `\u0067\u0068p_` + tok[4:]
	key, _ := json.Marshal(pem())
	sig := base64.StdEncoding.EncodeToString(noise(120))
	for name, c := range map[string]struct {
		in    string
		cats  []string
		keep  string
		block bool
	}{
		"escaped":         {in: `{"a":"x ` + escaped + ` \"y\""}`, cats: []string{"github_token"}},
		"pem":             {in: `{"a":[` + string(key) + `]}`, cats: []string{"private_key"}},
		"member name":     {in: `{"` + tok + `":1}`, cats: []string{"github_token"}},
		"sensitive name":  {in: `{"client_secret":"correct-horse"}`, cats: []string{"credential_assignment"}},
		"number":          {in: `{"a":4929123412341234}`, cats: []string{"known_secret"}},
		"signature":       {in: `{"signature":"` + sig + `","type":"thinking"}`, keep: sig},
		"redacted":        {in: `{"type":"redacted_thinking","data":"` + sig + `"}`, keep: sig},
		"image":           {in: `{"type":"base64","data":"` + sig + `"}`, keep: sig},
		"fake signature":  {in: `{"type":"text","signature":"` + tok + `"}`, cats: []string{"github_token"}},
		"text in data":    {in: `{"type":"base64","data":"see ` + tok + `"}`, cats: []string{"github_token"}},
		"token as data":   {in: `{"type":"base64","data":"` + tok + `"}`, cats: []string{"github_token"}, block: true},
		"encrypted token": {in: `{"encrypted_x":"` + tok + `"}`, cats: []string{"github_token"}, block: true},
		"pattern in data": {in: `{"type":"base64","data":"ACME0042"}`, cats: []string{"pattern:acme"}, block: true},
		"canary in image": {in: `{"type":"base64","data":"` + base64.StdEncoding.EncodeToString([]byte("zz agcanary12345 zz")) + `"}`, cats: []string{"canary"}, block: true},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := s.ScanModelJSON("body", []byte(c.in))
			if err != nil {
				t.Fatal(err)
			}
			var cats []string
			for _, f := range res.Findings {
				cats = append(cats, f.Category)
			}
			if !slices.Equal(cats, c.cats) || res.Blocked != c.block {
				t.Fatalf("got %v blocked=%v", res.Findings, res.Blocked)
			}
			if !json.Valid(res.Data) {
				t.Fatalf("invalid JSON: %q", res.Data)
			}
			if c.keep != "" && !bytes.Contains(res.Data, []byte(c.keep)) {
				t.Fatalf("altered opaque data: %q", res.Data)
			}
			if c.keep == "" && !c.block && !bytes.Contains(res.Data, []byte("[REDACTED:")) {
				t.Fatalf("not redacted: %q", res.Data)
			}
		})
	}
	for _, bad := range []string{`{"a":`, `{"a"}`, `[1,]`, `{"a":1}}`} {
		if _, err := s.ScanJSON("body", []byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Outside model requests nothing is opaque.
func TestScanJSONHasNoOpaqueFields(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "redact"})
	tok := samples["github_token"]
	for _, in := range []string{`{"type":"base64","data":"` + tok + `"}`, `{"encrypted_x":"` + tok + `"}`} {
		res, err := s.ScanJSON("body", []byte(in))
		if err != nil || res.Blocked || bytes.Contains(res.Data, []byte(tok)) {
			t.Errorf("%q %v", res.Data, err)
		}
	}
}

// Images must not trip a format by chance, or the conversation is stuck.
func TestRandomBase64IsQuiet(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "redact", Canary: "block", Canaries: []string{"agcanary12345"}})
	r := rand.New(rand.NewPCG(5, 6))
	img := make([]byte, 24<<20)
	for i := range img {
		img[i] = byte(r.Uint32())
	}
	res, err := s.ScanModelJSON("body", []byte(`{"type":"base64","data":"`+base64.StdEncoding.EncodeToString(img)+`"}`))
	if err != nil || len(res.Findings) > 0 {
		t.Fatalf("%+v %v", res.Findings, err)
	}
}

// Hostile input must not make a rule quadratic. Each case is a megabyte that
// would take minutes if one were.
func TestLinearOnHostileInput(t *testing.T) {
	s := scanner(t, api.DLP{Formats: "block", Entropy: "detect", Canary: "block", Canaries: []string{"agcanary12345"}})
	for _, unit := range []string{"sk-ant-", "eyJ", "eyJ.ey", "-----BEGIN PRIVATE KEY-----", "a://", "a://b:", "token=", "token=x", "token:token", "AKIA", "glpat-.", "=", "\\", "[REDACTED:", "a c a n a r y"} {
		start := time.Now()
		s.Scan("x", []byte(strings.Repeat(unit, 1<<20/len(unit))))
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%q took %v", unit, d)
		}
	}
}

func benchBody() []byte {
	var b strings.Builder
	b.WriteString(`{"model":"claude-x","messages":[`)
	for i := 0; b.Len() < 1<<20; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		text, _ := json.Marshal("func (g *gateway) handle(w http.ResponseWriter, r *http.Request) {\n\ttoken := r.Header.Get(\"X-Token\")\n\tif err := check(token); err != nil {\n\t\treturn // see https://example.com/docs?a=b\n\t}\n}\n")
		b.WriteString(`{"role":"user","content":[{"type":"text","text":` + string(text) + `}]}`)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

func benchConfig() api.DLP {
	return api.DLP{Formats: "redact", Entropy: "detect", Canary: "block", Canaries: []string{"agcanary-one-12345", "agcanary-two-67890"}}
}

func BenchmarkScan1MiB(b *testing.B) {
	s, body := scanner(b, benchConfig(), mixed), benchBody()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		s.Scan("body", body)
	}
}

func BenchmarkScanJSON1MiB(b *testing.B) {
	s, body := scanner(b, benchConfig(), mixed), benchBody()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		if _, err := s.ScanJSON("body", body); err != nil {
			b.Fatal(err)
		}
	}
}
