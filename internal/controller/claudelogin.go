package controller

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var claudeTokenRE = regexp.MustCompile(`^sk-ant-oat[A-Za-z0-9_-]{20,500}$`)

func (h *Home) claudeTokenPath() string { return h.path("keys", "claude.token") }

// CanLoginClaude reports why a Claude plan cannot be used, if it cannot. A
// plan token goes to Anthropic only.
func (h *Home) CanLoginClaude() error {
	if u := h.Config.Provider.Upstream; strings.TrimSuffix(u, "/") != "https://api.anthropic.com" {
		return fmt.Errorf("provider.upstream is %s, and a Claude plan works with https://api.anthropic.com only", u)
	}
	return nil
}

// SaveClaudeToken stores the token that "claude setup-token" prints and makes
// the configuration use it. Errors never quote the token.
func (h *Home) SaveClaudeToken(token string) error {
	if err := h.CanLoginClaude(); err != nil {
		return err
	}
	if strings.HasPrefix(token, "sk-ant-api") {
		return errors.New("that is an API key, not the token from claude setup-token")
	}
	if !claudeTokenRE.MatchString(token) {
		return errors.New("that is not a token from claude setup-token, which starts with sk-ant-oat")
	}
	if err := writeAtomic(h.claudeTokenPath(), []byte(token+"\n")); err != nil {
		return err
	}
	p := h.Config.Provider
	p.AuthScheme, p.CredentialFile = authSubscription, h.claudeTokenPath()
	return h.setProvider(p)
}

// LogoutClaude forgets the stored token. It stays valid at Anthropic.
func (h *Home) LogoutClaude() error {
	if p := h.Config.Provider; p.CredentialFile == h.claudeTokenPath() {
		p.AuthScheme, p.CredentialFile = "x-api-key", ""
		if err := h.setProvider(p); err != nil {
			return err
		}
	}
	if err := os.Remove(h.claudeTokenPath()); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// setProvider changes auth_scheme and credential_file of the provider in
// config.yaml and leaves everything else there, comments included.
func (h *Home) setProvider(p Provider) error {
	path := h.path("config.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if doc.Kind == 0 { // an empty file
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%s is not a mapping", path)
	}
	provider := member(root, "provider")
	if provider == nil || provider.Kind != yaml.MappingNode {
		provider = &yaml.Node{Kind: yaml.MappingNode}
		setMember(root, "provider", provider)
	}
	setMember(provider, "auth_scheme", &yaml.Node{Kind: yaml.ScalarNode, Value: p.AuthScheme})
	if p.CredentialFile == "" {
		setMember(provider, "credential_file", nil)
	} else {
		setMember(provider, "credential_file", &yaml.Node{Kind: yaml.ScalarNode, Value: p.CredentialFile})
	}
	var out bytes.Buffer
	e := yaml.NewEncoder(&out)
	e.SetIndent(2)
	if err := errors.Join(e.Encode(&doc), e.Close()); err != nil {
		return err
	}
	if err := writeAtomic(path, out.Bytes()); err != nil {
		return err
	}
	h.Config.Provider = p
	return nil
}

func member(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setMember sets or, with a nil value, removes a member of a mapping.
func setMember(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != key {
			continue
		}
		if v == nil {
			m.Content = slices.Delete(m.Content, i, i+2)
			return
		}
		old := m.Content[i+1]
		v.HeadComment, v.LineComment, v.FootComment = old.HeadComment, old.LineComment, old.FootComment
		m.Content[i+1] = v
		return
	}
	if v != nil {
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, v)
	}
}
