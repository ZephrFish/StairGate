package policy

import (
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"stairgate/internal/api"
)

// Verdict is what the policy alone says about an operation, before any grant.
type Verdict struct {
	Decision   api.Decision
	By, Reason string
}

var budgetForm = regexp.MustCompile(`^(tokens=0*[1-9][0-9]{0,14}|cost_usd=[0-9]{1,9}(\.[0-9]{1,6})?)$`)

// Simulate evaluates an operation without side effects. Anything malformed or
// unknown is denied. An empty op.Environment means the policy's own.
func Simulate(eff *api.Effective, op api.Operation) Verdict {
	deny := func(by, reason string) Verdict { return Verdict{api.Deny, by, reason} }
	if eff == nil {
		return deny("default-deny", "no policy")
	}
	if op.Environment != "" && op.Environment != eff.Environment {
		if op.Environment == production {
			return deny("environment", "production is not permitted by this policy")
		}
		return deny("environment", "the operation names a different environment from the policy")
	}

	reason := ""
	switch op.Op {
	case api.OpEgress:
		host, p, err := net.SplitHostPort(op.Target)
		port, perr := strconv.Atoi(p)
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if err != nil || perr != nil || port < 1 || port > 65535 || strings.HasPrefix(host, "*") || checkHost(host) != nil {
			return deny("default-deny", "target is not a valid host:port")
		}
		ok, _, by := api.EgressAllowed(eff, nil, time.Time{}, host, port)
		if ok {
			return Verdict{api.Allow, by, "every egress layer permits the destination"}
		}
		// Grants match the canonical form only.
		if op.Target != api.JoinHostPort(host, port) {
			return deny(by, "destination is not permitted; request it as "+api.JoinHostPort(host, port))
		}
		reason = "destination is not permitted by " + by
	case api.OpFile:
		t := op.Target
		if t == "" || t == "." || t == ".." || path.IsAbs(t) || strings.HasPrefix(t, "../") || path.Clean(t) != t || strings.ContainsRune(t, 0) {
			return deny("default-deny", "target is not a clean workspace-relative path")
		}
		for _, pattern := range eff.FSDeny {
			if MatchPath(pattern, t) {
				return deny("filesystem.deny", "matches deny pattern "+pattern+", which no approval can lift")
			}
		}
		reason = "sensitive files need an approval"
	case api.OpCredential:
		if !slices.Contains(eff.Credentials, op.Target) {
			return deny("credentials", "the credential is not one the policy lets agents request")
		}
		reason = "credentials need an approval"
	case api.OpBudget:
		_, amount, _ := strings.Cut(op.Target, "=")
		if !budgetForm.MatchString(op.Target) || strings.Trim(amount, "0.") == "" {
			return deny("default-deny", "target is not tokens=N or cost_usd=N with a positive amount")
		}
		reason = "raising a budget needs an approval"
	case api.OpApply:
		if op.Target == "" {
			return deny("default-deny", "no target repository")
		}
		reason = "applying changes needs an approval"
	default:
		return deny("default-deny", "unknown operation")
	}
	if r, ok := eff.Approvals.Operations[op.Op]; ok {
		return Verdict{api.RequireApproval, "approvals.operations." + op.Op, reason + " (" + rule(r) + ")"}
	}
	return deny("approvals.operations", reason+", and "+op.Op+" is not approvable")
}
