package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"stairgate/internal/profiles"

	"go.yaml.in/yaml/v3"
)

const maxFile = 1 << 20

// Document is one policy layer. A nil slice, map or pointer and an empty string
// mean the layer has no opinion. A non-nil empty slice or map is a constraint
// that permits nothing.
type Document struct {
	Source string `yaml:"-" json:"-"` // where it was read from; not part of its digest

	Version int    `yaml:"version"`
	Kind    string `yaml:"kind"`
	Name    string `yaml:"name"`

	// Global documents only.
	AllowProduction *bool    `yaml:"allow_production"`
	AllowedProfiles []string `yaml:"allowed_profiles"`

	Filesystem    Filesystem    `yaml:"filesystem"`
	Network       Network       `yaml:"network"`
	Model         Model         `yaml:"model"`
	DLP           DLP           `yaml:"dlp"`
	Limits        Limits        `yaml:"limits"`
	Approvals     Approvals     `yaml:"approvals"`
	Environment   Environment   `yaml:"environment"`
	Credentials   []string      `yaml:"credentials"`
	Isolation     string        `yaml:"isolation"`
	Observability Observability `yaml:"observability"`
}

// Parse decodes and validates exactly one document. Errors carry line
// numbers and the schema's own names, never text from the document: it may be
// secret, or hostile to the terminal that shows the error.
func Parse(src string, data []byte) (*Document, error) {
	d, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", src, err)
	}
	d.Source = src
	return d, nil
}

func parse(data []byte) (*Document, error) {
	if len(data) > maxFile {
		return nil, errors.New("larger than 1 MiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err == io.EOF {
		return nil, errors.New("empty document")
	} else if err != nil {
		return nil, redact(err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("must contain exactly one YAML document")
	}
	if len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode || len(root.Content[0].Content) == 0 {
		return nil, errors.New("must be a non-empty mapping")
	}
	if err := strict(root.Content[0], ""); err != nil {
		return nil, err
	}
	// Node.Decode cannot reject unknown keys, so the bytes are decoded again.
	dec = yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	d := new(Document)
	if err := dec.Decode(d); err != nil {
		return nil, redact(err)
	}
	if err := d.validate(); err != nil {
		return nil, err
	}
	return d, nil
}

// strict rejects YAML features that make a document mean something other than
// what a reviewer sees, and coercions the decoder would perform silently.
func strict(n *yaml.Node, key string) error {
	fail := func(what string) error { return fmt.Errorf("line %d: %s", n.Line, what) }
	switch {
	case n.Kind == yaml.AliasNode || n.Anchor != "":
		return fail("anchors and aliases are not allowed")
	case n.Style&yaml.TaggedStyle != 0:
		return fail("explicit tags are not allowed")
	}
	switch n.Kind {
	case yaml.MappingNode:
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" {
				return fail("keys must be plain strings")
			}
			if seen[k.Value] {
				return fmt.Errorf("line %d: duplicate key", k.Line)
			}
			seen[k.Value] = true
			if err := strict(k, ""); err != nil {
				return err
			}
			if err := strict(n.Content[i+1], k.Value); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if err := strict(c, ""); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!null":
			// "egress:" with nothing after it must not read as "no opinion".
			return fail("null value; omit the key or write an explicit empty list")
		case "!!float":
			if key != "cpus" && key != "max_cost_usd" {
				return fail("fractional number where none is allowed")
			}
		}
	}
	return nil
}

// valueError is an error whose text is ours alone, so redact may pass it on.
type valueError string

func (e valueError) Error() string { return string(e) }

var lineForm = regexp.MustCompile(`^(?:yaml: )?line ([0-9]{1,9}): `)

// redact replaces a YAML library error, which may quote keys, anchors and
// values, with its line number and a fixed description.
func redact(err error) error {
	var ve valueError
	if errors.As(err, &ve) {
		return ve
	}
	describe := func(msg, what string) string {
		if m := lineForm.FindStringSubmatch(msg); m != nil {
			return "line " + m[1] + ": " + what
		}
		return what
	}
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return errors.New(describe(err.Error(), "not valid YAML"))
	}
	out := make([]string, len(te.Errors))
	for i, e := range te.Errors {
		out[i] = describe(e, "unknown key or value of the wrong type")
	}
	return errors.New(strings.Join(out, "; "))
}

// Load reads a document from a regular file. The final path component must not
// be a symbolic link, because repository policies come from untrusted trees.
func Load(path string) (*Document, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	} else if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("policy %s: not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return Parse(path, data)
}

// Builtin returns an embedded profile.
func Builtin(profile string) (*Document, error) {
	if !slices.Contains(Profiles(), profile) {
		return nil, fmt.Errorf("policy: no built-in profile %q; have %s", profile, strings.Join(Profiles(), ", "))
	}
	data, err := profiles.FS.ReadFile(profile + ".yaml")
	if err != nil {
		return nil, err
	}
	return Parse("builtin:"+profile, data)
}

// Profiles lists the embedded profiles in alphabetical order.
func Profiles() []string {
	entries, err := profiles.FS.ReadDir(".")
	if err != nil {
		panic(err) // the embedded root always exists
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = strings.TrimSuffix(e.Name(), ".yaml")
	}
	return names
}

// Duration is written with a unit, for example 8h or 90m.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if n.Kind != yaml.ScalarNode || err != nil {
		return valueError(fmt.Sprintf("line %d: not a duration such as 8h or 90m", n.Line))
	}
	*d = Duration(v)
	return nil
}

// Size is a byte count, written as an integer or with a decimal (GB) or binary
// (GiB) unit.
type Size int64

var sizeForm = regexp.MustCompile(`^([0-9]{1,18}) ?(B|[KMGT]i?B)?$`)

func (s *Size) UnmarshalYAML(n *yaml.Node) error {
	bad := valueError(fmt.Sprintf("line %d: not a size such as 25GB or 4GiB", n.Line))
	m := sizeForm.FindStringSubmatch(n.Value)
	if n.Kind != yaml.ScalarNode || m == nil {
		return bad
	}
	v, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return bad
	}
	if len(m[2]) > 1 {
		base := int64(1000)
		if m[2][1] == 'i' {
			base = 1024
		}
		for range strings.IndexByte("KMGT", m[2][0]) + 1 {
			if v > (1<<63-1)/base {
				return bad
			}
			v *= base
		}
	}
	*s = Size(v)
	return nil
}
