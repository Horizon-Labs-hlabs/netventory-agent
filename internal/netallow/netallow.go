// Package netallow implements NV_NET_ALLOW: an optional, local limit on the
// networks the agent scans (netscan) and queries (SNMP). Netventory cannot
// widen it, so a compromised server cannot point the agent's scans or SNMP
// credentials at networks the operator did not intend.
//
// Entries are IP addresses or CIDRs. Host names are not allowed here: SNMP
// host names are resolved by the agent and every resolved address must be
// inside the list.
package netallow

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

const maxEntries = 256

// Allow is a parsed NV_NET_ALLOW. A nil *Allow allows everything.
type Allow struct {
	prefixes []netip.Prefix
	resolver *net.Resolver
}

// Parse reads a comma, semicolon or whitespace separated list of IPs and
// CIDRs. An empty string returns nil (no limit). 0.0.0.0/0 and ::/0 are
// refused: they would look like a limit and be none.
func Parse(s string) (*Allow, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' })
	if len(fields) == 0 {
		return nil, nil
	}
	if len(fields) > maxEntries {
		return nil, fmt.Errorf("at most %d entries", maxEntries)
	}
	a := &Allow{resolver: net.DefaultResolver}
	for _, f := range fields {
		var p netip.Prefix
		if strings.Contains(f, "/") {
			var err error
			if p, err = netip.ParsePrefix(f); err != nil {
				return nil, fmt.Errorf("%q: invalid CIDR", f)
			}
		} else {
			ip, err := netip.ParseAddr(f)
			if err != nil || ip.Zone() != "" {
				return nil, fmt.Errorf("%q: not an IP address or CIDR", f)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("%q: invalid mapped prefix", f)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%q allows everything; leave NV_NET_ALLOW empty instead", f)
		}
		a.prefixes = append(a.prefixes, p.Masked())
	}
	return a, nil
}

// String lists the entries for logs.
func (a *Allow) String() string {
	if a == nil {
		return "unrestricted"
	}
	out := make([]string, len(a.prefixes))
	for i, p := range a.prefixes {
		out[i] = p.String()
	}
	return strings.Join(out, ",")
}

// Contains reports whether ip may be scanned or queried.
func (a *Allow) Contains(ip netip.Addr) bool {
	if a == nil {
		return true
	}
	ip = ip.Unmap()
	for _, p := range a.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Filter returns the allowed addresses and how many were dropped.
func (a *Allow) Filter(addrs []netip.Addr) ([]netip.Addr, int) {
	if a == nil {
		return addrs, 0
	}
	out := addrs[:0:0]
	for _, ip := range addrs {
		if a.Contains(ip) {
			out = append(out, ip)
		}
	}
	return out, len(addrs) - len(out)
}

// ErrDenied marks a target outside NV_NET_ALLOW.
var ErrDenied = fmt.Errorf("outside NV_NET_ALLOW")

// Resolve returns an allowed address for host: the host itself if it is an
// IP, otherwise the first resolved address inside the list. The caller then
// connects to that address, so DNS cannot redirect it after the check. The
// error never names the resolved addresses: it goes back to the server.
func (a *Allow) Resolve(ctx context.Context, host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !a.Contains(ip) {
			return "", fmt.Errorf("%s is %w", host, ErrDenied)
		}
		return ip.Unmap().String(), nil
	}
	if a == nil {
		return host, nil
	}
	ips, err := a.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if a.Contains(ip) {
			return ip.Unmap().String(), nil
		}
	}
	return "", fmt.Errorf("%s does not resolve into NV_NET_ALLOW", host)
}
