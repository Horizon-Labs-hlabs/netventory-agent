// Package httpallow implements NV_HTTP_ALLOW: an optional, local limit on
// which systems the agent may contact for HTTP sources. Netventory cannot
// widen it, so a compromised server cannot use the agent and the
// credentials it hands out against other systems in the agent's network.
//
// Entries are host names (pve.example.lan), domain wildcards (*.example.lan,
// matching subdomains only), IP addresses or CIDRs. A host name entry allows
// that name whatever it resolves to; any other host must resolve to an
// address inside one of the CIDRs, checked for every connection.
package httpallow

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const maxEntries = 256

// Allow is a parsed NV_HTTP_ALLOW. A nil *Allow allows everything.
type Allow struct {
	names    map[string]bool
	suffixes []string // ".example.lan"
	prefixes []netip.Prefix
	resolver *net.Resolver
	dialer   *net.Dialer
}

// Parse reads a comma, semicolon or whitespace separated list. An empty
// string returns nil (no limit).
func Parse(s string) (*Allow, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' })
	if len(fields) == 0 {
		return nil, nil
	}
	if len(fields) > maxEntries {
		return nil, fmt.Errorf("at most %d entries", maxEntries)
	}
	a := &Allow{names: map[string]bool{}, resolver: net.DefaultResolver,
		dialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}}
	for _, f := range fields {
		f = strings.ToLower(strings.TrimSuffix(f, "."))
		switch {
		case strings.Contains(f, "/"):
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, fmt.Errorf("%q: invalid CIDR", f)
			}
			if p.Bits() == 0 {
				return nil, fmt.Errorf("%q allows everything; leave NV_HTTP_ALLOW empty instead", f)
			}
			a.prefixes = append(a.prefixes, p.Masked())
		case strings.HasPrefix(f, "*."):
			d := f[1:]
			if !validName(d[1:]) || !strings.Contains(d[1:], ".") {
				return nil, fmt.Errorf("%q: invalid wildcard (use *.example.lan)", f)
			}
			a.suffixes = append(a.suffixes, d)
		default:
			if ip, err := netip.ParseAddr(f); err == nil {
				if ip.Zone() != "" {
					return nil, fmt.Errorf("%q: zones are not supported", f)
				}
				a.prefixes = append(a.prefixes, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
				continue
			}
			if !validName(f) {
				return nil, fmt.Errorf("%q: neither host name, *.domain, IP nor CIDR", f)
			}
			a.names[f] = true
		}
	}
	return a, nil
}

func validName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// String lists the entries for logs.
func (a *Allow) String() string {
	if a == nil {
		return "unrestricted"
	}
	var out []string
	for n := range a.names {
		out = append(out, n)
	}
	for _, s := range a.suffixes {
		out = append(out, "*"+s)
	}
	for _, p := range a.prefixes {
		out = append(out, p.String())
	}
	return strings.Join(out, ",")
}

func (a *Allow) nameAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if a.names[host] {
		return true
	}
	for _, s := range a.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

func (a *Allow) addrAllowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range a.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ErrDenied marks a target outside NV_HTTP_ALLOW.
var ErrDenied = errors.New("outside NV_HTTP_ALLOW")

// CheckURL refuses a URL whose host can never be allowed: a host name that
// matches no name entry while no CIDR is configured, or an IP outside the
// CIDRs. Host names that may resolve into a CIDR are checked again on dial.
func (a *Allow) CheckURL(raw string) error {
	if a == nil || raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid URL %q", raw)
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if !a.addrAllowed(ip) {
			return fmt.Errorf("%s is %w", host, ErrDenied)
		}
		return nil
	}
	if a.nameAllowed(host) || len(a.prefixes) > 0 {
		return nil
	}
	return fmt.Errorf("%s is %w", host, ErrDenied)
}

// DialContext dials only allowed destinations. It resolves host names itself
// and connects to an allowed address, so DNS cannot point a connection
// elsewhere between the check and the dial.
func (a *Allow) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !a.addrAllowed(ip) {
			return nil, fmt.Errorf("%s is %w", host, ErrDenied)
		}
		return a.dialer.DialContext(ctx, network, addr)
	}
	if a.nameAllowed(host) {
		return a.dialer.DialContext(ctx, network, addr)
	}
	ips, err := a.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	// The error goes back to the server: it must not reveal what internal
	// names resolve to, or the agent becomes a DNS oracle for the server.
	lastErr := fmt.Errorf("%s does not resolve into NV_HTTP_ALLOW: %w", host, ErrDenied)
	for _, ip := range ips {
		if !a.addrAllowed(ip) {
			continue
		}
		c, err := a.dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
