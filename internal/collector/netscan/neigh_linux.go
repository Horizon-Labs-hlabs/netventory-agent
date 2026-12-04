//go:build linux

package netscan

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// neighbors returns the kernel's IPv4 ARP and IPv6 NDP tables. Netlink gives
// the NUD state (reachable vs. cached); /proc/net/arp is the fallback.
func neighbors() (map[netip.Addr]neighbor, string) {
	if m, err := netlinkNeighbors(); err == nil {
		return m, "netlink"
	}
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return map[netip.Addr]neighbor{}, ""
	}
	defer func() { _ = f.Close() }()
	return parseProcARP(f), "/proc/net/arp"
}

func netlinkNeighbors() (map[netip.Addr]neighbor, error) {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	names := map[int32]string{}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			names[int32(i.Index)] = i.Name //nolint:gosec // interface indexes fit in int32
		}
	}
	out := map[netip.Addr]neighbor{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		addr, n, ok := parseNdMsg(m.Data)
		if !ok {
			continue
		}
		n.Iface = names[int32(binary.NativeEndian.Uint32(m.Data[4:8]))] //nolint:gosec // ifindex is int32 on the wire
		out[addr] = n
	}
	return out, nil
}

// parseNdMsg decodes struct ndmsg followed by rtattrs (NDA_DST, NDA_LLADDR).
func parseNdMsg(b []byte) (netip.Addr, neighbor, bool) {
	var n neighbor
	if len(b) < unix.SizeofNdMsg {
		return netip.Addr{}, n, false
	}
	state := binary.NativeEndian.Uint16(b[8:10])
	if state&(unix.NUD_REACHABLE|unix.NUD_STALE|unix.NUD_DELAY|unix.NUD_PROBE|unix.NUD_PERMANENT) == 0 {
		return netip.Addr{}, n, false // incomplete / failed / noarp
	}
	n.Reachable = state&(unix.NUD_REACHABLE|unix.NUD_DELAY|unix.NUD_PROBE) != 0
	var addr netip.Addr
	rest := b[unix.SizeofNdMsg:]
	for len(rest) >= unix.SizeofRtAttr {
		l := int(binary.NativeEndian.Uint16(rest[0:2]))
		typ := binary.NativeEndian.Uint16(rest[2:4])
		if l < unix.SizeofRtAttr || l > len(rest) {
			break
		}
		val := rest[unix.SizeofRtAttr:l]
		switch typ {
		case unix.NDA_DST:
			if a, ok := netip.AddrFromSlice(val); ok {
				addr = a.Unmap()
			}
		case unix.NDA_LLADDR:
			n.MAC = append(net.HardwareAddr(nil), val...)
		}
		al := (l + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
		if al > len(rest) {
			break
		}
		rest = rest[al:]
	}
	if !addr.IsValid() || len(n.MAC) != 6 || isZeroMAC(n.MAC) {
		return netip.Addr{}, n, false
	}
	return addr, n, true
}
