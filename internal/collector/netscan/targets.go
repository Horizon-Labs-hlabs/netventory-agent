package netscan

import (
	"fmt"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	minBits4   = 16      // at most a /16 per IPv4 target
	minBits6   = 112     // at most 65536 addresses per IPv6 target
	maxAddrs   = 1 << 18 // overall cap per source
	maxPorts   = 1024
	maxRate    = 10000
	maxWorkers = 1024
)

// commonPorts is a small, fast default list (TCP only; SNMP 161/udp is the
// SNMP collector's job).
var commonPorts = []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 515, 548, 554, 631, 993, 995,
	1883, 3306, 3389, 5000, 5001, 5432, 5900, 6443, 8006, 8080, 8443, 8883, 9100, 9443, 10000}

// tcpPingPorts are tried when ICMP is unavailable or blocked.
var tcpPingPorts = []int{80, 443, 22, 445, 3389, 8080}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// expandTargets validates targets (max /16 each), applies the exclusion list
// and skips network/broadcast addresses. The result is sorted and unique.
func expandTargets(targets []string, exclude string) ([]netip.Addr, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets configured")
	}
	var excl []netip.Prefix
	for _, e := range protocol.SplitList(exclude) {
		if strings.TrimSpace(e) == "" {
			continue
		}
		p, err := parsePrefixOrAddr(e)
		if err != nil {
			return nil, fmt.Errorf("exclude %q: invalid address or CIDR", strings.TrimSpace(e))
		}
		excl = append(excl, p)
	}
	seen := map[netip.Addr]struct{}{}
	for _, t := range targets {
		p, err := parsePrefixOrAddr(t)
		if err != nil {
			return nil, fmt.Errorf("target %q: invalid address or CIDR", t)
		}
		a := p.Addr()
		if a.Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("target %q: invalid mapped prefix", t)
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96).Masked()
			a = p.Addr()
		}
		if a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, fmt.Errorf("target %q: not a unicast network", t)
		}
		if a.Is4() && p.Bits() < minBits4 {
			return nil, fmt.Errorf("target %q is larger than /%d", t, minBits4)
		}
		if a.Is6() && p.Bits() < minBits6 {
			return nil, fmt.Errorf("target %q is larger than /%d", t, minBits6)
		}
		hostBits := a.BitLen() - p.Bits()
		first := p.Addr()
		last := lastAddr(p)
		cur := first
		for {
			skip := hostBits >= 2 && (cur == first || (a.Is4() && cur == last))
			if !skip && !excluded(cur, excl) {
				seen[cur] = struct{}{}
				if len(seen) > maxAddrs {
					return nil, fmt.Errorf("targets contain more than %d addresses", maxAddrs)
				}
			}
			if cur == last {
				break
			}
			cur = cur.Next()
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func excluded(a netip.Addr, excl []netip.Prefix) bool {
	for _, p := range excl {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	host := len(b)*8 - p.Bits()
	for i := len(b) - 1; i >= 0 && host > 0; i-- {
		n := min(host, 8)
		b[i] |= byte(0xff >> (8 - n))
		host -= n
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// parsePorts accepts "common" (default), "none" or a list like "22,80,8000-8010".
func parsePorts(s string) ([]int, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", "common", "default":
		return append([]int(nil), commonPorts...), nil
	case "none", "off":
		return nil, nil
	}
	set := map[int]struct{}{}
	for _, part := range protocol.SplitList(s) {
		part = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(part), "/tcp"))
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			return nil, fmt.Errorf("ports: %q is not a port", part)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
				return nil, fmt.Errorf("ports: %q is not a range", part)
			}
		}
		if a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("ports: %q out of range", part)
		}
		for p := a; p <= b; p++ {
			set[p] = struct{}{}
			if len(set) > maxPorts {
				return nil, fmt.Errorf("ports: more than %d ports", maxPorts)
			}
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func parseIntOpt(opts map[string]string, key string, def, lo, hi int) (int, error) {
	v := strings.TrimSpace(opts[key])
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s must be a number between %d and %d", key, lo, hi)
	}
	return n, nil
}
