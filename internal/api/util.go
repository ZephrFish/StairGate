package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Digest returns "sha256:<hex>" over the JSON encoding of v. encoding/json
// orders map keys and struct fields deterministically, which is all the
// canonicalisation these types need.
func Digest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic("api: undigestable value: " + err.Error()) // only our own plain types are digested
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NewID returns prefix plus 80 random bits.
func NewID(prefix string) string {
	var b [10]byte
	rand.Read(b[:]) // never fails since Go 1.24
	return prefix + hex.EncodeToString(b[:])
}

func JoinHostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// Printable makes text from an untrusted source safe to show on a terminal:
// anything that is not a printable character, a newline or a tab is escaped.
// That covers ANSI sequences, C1 controls and bidirectional overrides.
func Printable(s string) string {
	if strings.IndexFunc(s, unsafeRune) < 0 && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], "\uFFFD"):
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !unsafeRune(r):
			b.WriteRune(r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default: // as JSON writes it, so that escaped JSON output stays valid
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool { return r != '\n' && r != '\t' && !unicode.IsPrint(r) }
