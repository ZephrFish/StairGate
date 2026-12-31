package api

import (
	"testing"
	"unicode/utf8"
)

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"plain £ text\n\tok": "plain £ text\n\tok",
		"\x1b]52;c;AAAA\x07": `\u001b]52;c;AAAA\u0007`,
		"a\rb":               `a\u000db`,
		"\u009b31m":          `\u009b31m`,
		"file\u202Egnp.exe":  `file\u202egnp.exe`,
		"bad\xffbyte\uFFFD":  `bad\xffbyte` + "\uFFFD",
		"\U000E0041tag":      `\udb40\udc41tag`,
	} {
		if got := Printable(in); got != want || !utf8.ValidString(got) {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
	}
}
