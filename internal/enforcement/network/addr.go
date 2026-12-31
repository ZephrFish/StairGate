package network

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var (
	// Instance metadata and credential services, and what may disguise them.
	// Never reachable.
	metadataNets = prefixes(
		"169.254.169.0/24", "169.254.170.0/24", // AWS, GCP, Azure, ECS, EKS
		"100.100.100.200/32", // Alibaba
		"168.63.129.16/32",   // Azure host
		"192.0.0.192/32",     // Oracle
		"fd00:ec2::/32", "fd20:ce::254/128",
		// Local-use NAT64. Where the IPv4 address sits depends on the operator's
		// prefix length, so a metadata address in it cannot be recognised.
		"64:ff9b:1::/48",
	)
	// Not covered by the netip predicates; reachable only with AllowPrivate.
	internalNets = prefixes(
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"fec0::/10", "2001:db8::/32", "100::/64",
	)
	// IPv6 forms that carry an IPv4 destination: compatible, NAT64,
	// Teredo and 6to4. Mapped addresses never match a Prefix, see permitted.
	translatedNets = prefixes("::/96", "64:ff9b::/96", "2001::/32", "2002::/16")
)

func within(nets []netip.Prefix, a netip.Addr) bool {
	for _, p := range nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// embedded returns the IPv4 address inside a translated form.
func embedded(a netip.Addr) netip.Addr {
	b := a.As16()
	v := binary.BigEndian.Uint32(b[12:])
	if a.Is6() && b[0] == 0x20 && b[1] == 0x02 { // 6to4
		v = binary.BigEndian.Uint32(b[2:])
	} else if b[0] == 0x20 && b[1] == 0x01 { // Teredo, obfuscated
		v = ^v
	}
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], v)
	return netip.AddrFrom4(out)
}

// permitted decides whether the gateway may connect to a.
func permitted(a netip.Addr, private bool) bool {
	if !a.IsValid() || a.Zone() != "" || within(metadataNets, a) || a.IsUnspecified() || a.IsMulticast() ||
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if a.Is4In6() || a.Is6() && within(translatedNets, a) && !a.IsLoopback() {
		return private && permitted(embedded(a), true)
	}
	if private {
		return true
	}
	return a.IsGlobalUnicast() && !a.IsPrivate() && !within(internalNets, a)
}

var (
	errHost    = errors.New("invalid destination")
	errAddress = errors.New("destination address not permitted")
)

// canonicalHost validates a requested host. ip is set for a literal.
func canonicalHost(h string) (host string, ip netip.Addr, err error) {
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Zone() != "" {
			return "", ip, errHost
		}
		return ip.String(), ip, nil
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 {
		return "", ip, errHost
	}
	var label string
	for label = range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ip, errHost
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", ip, errHost
			}
		}
	}
	// A numeric last label is an IPv4 address in one of its legacy spellings.
	if _, err := strconv.ParseUint(label, 0, 64); err == nil || strings.Trim(label, "0123456789") == "" {
		return "", ip, errHost
	}
	return h, ip, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 || s[0] == '+' {
		return 0, errHost
	}
	return int(n), nil
}

// dial resolves host here, then connects only to addresses that pass. The
// Control hook repeats the check on the address actually used.
func (g *gateway) dial(ctx context.Context, host string, port int, private bool) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		found, err := g.opt.lookup(ctx, host)
		if err != nil {
			return nil, &net.DNSError{Err: "lookup failed", IsTimeout: ctx.Err() != nil}
		}
		for _, a := range found {
			addrs = append(addrs, a.Unmap()) // the resolver reports A records in mapped form
		}
	}
	d := net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !permitted(ap.Addr(), private) {
				return errAddress
			}
			return nil
		},
	}
	err := error(&net.DNSError{Err: "no addresses"})
	tried := 0
	for _, a := range addrs {
		if !permitted(a, private) {
			if tried == 0 {
				err = errAddress
			}
			continue
		}
		if tried++; tried > 4 {
			break
		}
		conn, dialErr := d.DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	return nil, err
}

func (g *gateway) dialUpstream(ctx context.Context, _, _ string) (net.Conn, error) {
	return g.dial(ctx, g.upstreamHost, urlPort(g.upstream), g.lab)
}

// failureClass reduces an error to a word, since error text may quote
// addresses, URLs or header values.
func failureClass(err error) string {
	var dns *net.DNSError
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errAddress):
		return "denied"
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return "connection"
}
