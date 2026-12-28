package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// ErrEgressBlocked is returned when an outbound proxy target violates the server's EgressPolicy.
var ErrEgressBlocked = errors.New("rift: destination blocked by server egress policy")

var privatePrefixes = mustParsePrefixes(
	"0.0.0.0/8",          // RFC 1122 "this network"
	"10.0.0.0/8",         // RFC 1918 private
	"100.64.0.0/10",      // RFC 6598 CGNAT / Tailscale
	"127.0.0.0/8",        // RFC 1122 loopback
	"169.254.0.0/16",     // RFC 3927 link-local & cloud metadata (169.254.169.254)
	"172.16.0.0/12",      // RFC 1918 private
	"192.0.0.0/24",       // IETF protocol assignments
	"192.168.0.0/16",     // RFC 1918 private
	"198.18.0.0/15",      // RFC 2544 benchmark
	"224.0.0.0/4",        // Multicast
	"240.0.0.0/4",        // Reserved / broadcast
	"::/128",             // IPv6 unspecified
	"::1/128",            // IPv6 loopback
	"fc00::/7",           // IPv6 Unique Local Address (ULA)
	"fe80::/10",          // IPv6 link-local
	"ff00::/8",           // IPv6 multicast
	"100::/64",           // RFC 6666 discard-only
	"2001:db8::/32",      // Documentation
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EgressPolicy controls which resolved destination IPs the RIFT exit server is allowed to dial.
// Enforcement occurs inside net.Dialer.Control on the resolved socket address right before connect(),
// defending against both direct private-IP access and DNS rebinding attacks.
type EgressPolicy struct {
	BlockPrivate bool
	AllowCIDRs   []netip.Prefix // If non-empty, ONLY IPs matching AllowCIDRs are permitted (unless in DenyCIDRs).
	DenyCIDRs    []netip.Prefix // Explicitly blocked CIDR ranges.
}

// ParseCIDRList parses a comma-separated list of CIDR prefixes (e.g. "1.1.1.0/24,8.8.8.8/32").
func ParseCIDRList(csv string) ([]netip.Prefix, error) {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil, nil
	}
	parts := strings.Split(csv, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, raw := range parts {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid IP/CIDR %q: %w", s, err)
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// CheckAddr verifies whether addr is allowed by the egress policy.
func (p *EgressPolicy) CheckAddr(addr netip.Addr) error {
	if p == nil {
		return nil
	}
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrEgressBlocked)
	}
	// Always unmap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254 -> 169.254.169.254)
	// so mapped addresses can never bypass IPv4 block rules.
	addr = addr.Unmap()

	for _, deny := range p.DenyCIDRs {
		if deny.Contains(addr) {
			return fmt.Errorf("%w: %s matches deny rule %s", ErrEgressBlocked, addr, deny)
		}
	}
	if len(p.AllowCIDRs) > 0 {
		allowed := false
		for _, allow := range p.AllowCIDRs {
			if allow.Contains(addr) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: %s not in allowlist", ErrEgressBlocked, addr)
		}
	}
	if p.BlockPrivate {
		for _, priv := range privatePrefixes {
			if priv.Contains(addr) {
				return fmt.Errorf("%w: %s is in restricted range %s", ErrEgressBlocked, addr, priv)
			}
		}
	}
	return nil
}

// Dialer returns a net.Dialer that enforces p on the resolved destination IP right before connect().
func (p *EgressPolicy) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid target %q", ErrEgressBlocked, address)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: unparseable resolved IP %q", ErrEgressBlocked, host)
			}
			return p.CheckAddr(addr)
		},
	}
}

// WrapDialContext wraps a DialContext function to check literal IPs before dialing
// (used when custom DialContext is injected; for default TCP dialing, Dialer.Control enforces post-DNS checks too).
func (p *EgressPolicy) WrapDialContext(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if p == nil {
		return dialFn
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEgressBlocked, err)
		}
		if addr, perr := netip.ParseAddr(host); perr == nil {
			if cerr := p.CheckAddr(addr); cerr != nil {
				return nil, cerr
			}
		}
		return dialFn(ctx, network, address)
	}
}
