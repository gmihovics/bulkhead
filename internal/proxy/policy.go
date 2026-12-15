package proxy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Policy decides which upstream hosts a sandbox may reach.
type Policy struct {
	// AllowAll permits any public host. Private addresses are still blocked
	// unless AllowPrivate is set.
	AllowAll bool `json:"allowAll,omitempty"`
	// Allow lists exact hostnames or "*.suffix" wildcards (subdomains only).
	Allow []string `json:"allow,omitempty"`
	// AllowPrivate permits dialing loopback, private, link-local (including
	// cloud metadata endpoints) and other non-public addresses.
	AllowPrivate bool `json:"allowPrivate,omitempty"`
}

// NormalizeHostPattern validates an allowlist entry and returns its canonical
// form: an exact hostname or IP, or "*.suffix" for subdomains of suffix.
// URLs, ports and other wildcards are rejected rather than accepted and
// silently never matched.
func NormalizeHostPattern(s string) (string, error) {
	p := normalizeHost(strings.TrimSpace(s))
	host, wildcard := strings.CutPrefix(p, "*.")
	if _, err := netip.ParseAddr(host); err == nil {
		if wildcard {
			return "", fmt.Errorf("invalid host %q: wildcards apply to names, not IP addresses", s)
		}
		return p, nil
	}
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("invalid host %q", s)
	}
	for _, label := range strings.Split(host, ".") {
		if !validLabel(label) {
			return "", fmt.Errorf("invalid host %q: use a hostname like api.example.com or *.example.com, without scheme, port or path", s)
		}
	}
	if wildcard && !strings.Contains(host, ".") {
		return "", fmt.Errorf("invalid host %q: wildcard would match an entire top-level domain", s)
	}
	return p, nil
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (p Policy) Equal(o Policy) bool {
	return p.AllowAll == o.AllowAll && p.AllowPrivate == o.AllowPrivate && slices.Equal(p.Allow, o.Allow)
}

// Normalize validates and canonicalizes every allowlist entry, dropping duplicates.
func (p Policy) Normalize() (Policy, error) {
	out := p
	out.Allow = nil
	seen := map[string]bool{}
	for _, h := range p.Allow {
		n, err := NormalizeHostPattern(h)
		if err != nil {
			return Policy{}, err
		}
		if !seen[n] {
			seen[n] = true
			out.Allow = append(out.Allow, n)
		}
	}
	return out, nil
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func (p Policy) AllowsHost(host string) bool {
	if p.AllowAll {
		return true
	}
	host = normalizeHost(host)
	for _, pattern := range p.Allow {
		pattern = normalizeHost(pattern)
		if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
			if strings.HasSuffix(host, "."+suffix) {
				return true
			}
		} else if host == pattern {
			return true
		}
	}
	return false
}

// AllowsAddr is checked against the resolved address at dial time, so a
// permitted hostname cannot be pointed at internal infrastructure.
func (p Policy) AllowsAddr(addr netip.Addr) bool {
	if p.AllowPrivate {
		return true
	}
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !isSpecialPurpose(addr)
}

var specialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("fd00:ec2::/32"),  // AWS IMDS over IPv6
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("169.254.0.0/16"), // link-local (metadata), defensive
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("255.255.255.255/32"),
}

func isSpecialPurpose(addr netip.Addr) bool {
	for _, p := range specialPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
