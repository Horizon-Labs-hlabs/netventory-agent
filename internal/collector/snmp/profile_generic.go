package snmp

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

// SNMPv2-MIB system group.
const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysUpTime   = "1.3.6.1.2.1.1.3.0"
	oidSysContact  = "1.3.6.1.2.1.1.4.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidSysLocation = "1.3.6.1.2.1.1.6.0"
)

// IF-MIB.
const (
	oidIfDescr       = "1.3.6.1.2.1.2.2.1.2"
	oidIfType        = "1.3.6.1.2.1.2.2.1.3"
	oidIfPhysAddress = "1.3.6.1.2.1.2.2.1.6"
	oidIfAdminStatus = "1.3.6.1.2.1.2.2.1.7"
	oidIfOperStatus  = "1.3.6.1.2.1.2.2.1.8"
	oidIfName        = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfHighSpeed   = "1.3.6.1.2.1.31.1.1.1.15"
	oidIfAlias       = "1.3.6.1.2.1.31.1.1.1.18"
)

// IP-MIB.
const (
	oidIPAdEntIfIndex   = "1.3.6.1.2.1.4.20.1.2"
	oidIPAddressIfIndex = "1.3.6.1.2.1.4.34.1.3"
	oidIPAddressType    = "1.3.6.1.2.1.4.34.1.4" // 1 unicast, 2 anycast, 3 broadcast
)

// ENTITY-MIB entPhysicalTable.
const (
	oidEntPhysical      = "1.3.6.1.2.1.47.1.1.1.1"
	oidEntPhysDescr     = oidEntPhysical + ".2"
	oidEntPhysClass     = oidEntPhysical + ".5"
	oidEntPhysHwRev     = oidEntPhysical + ".8"
	oidEntPhysSwRev     = oidEntPhysical + ".10"
	oidEntPhysSerial    = oidEntPhysical + ".11"
	oidEntPhysMfgName   = oidEntPhysical + ".12"
	oidEntPhysModelName = oidEntPhysical + ".13"
)

// LLDP-MIB.
const (
	oidLldpLocChassisIDSubtype = "1.0.8802.1.1.2.1.3.1.0"
	oidLldpLocChassisID        = "1.0.8802.1.1.2.1.3.2.0"
	oidLldpRemChassisIDSubtype = "1.0.8802.1.1.2.1.4.1.1.4"
	oidLldpRemChassisID        = "1.0.8802.1.1.2.1.4.1.1.5"
	oidLldpRemPortID           = "1.0.8802.1.1.2.1.4.1.1.7"
	oidLldpRemSysName          = "1.0.8802.1.1.2.1.4.1.1.9"
)

// ifType values that are physical or logical network ports worth listing.
var listedIfTypes = map[int64]bool{6: true, 7: true, 62: true, 69: true, 71: true, 117: true, 135: true, 136: true, 161: true, 209: true, 53: true}

// ethernetIfTypes are front-panel ports for switch port statistics.
var ethernetIfTypes = map[int64]bool{6: true, 62: true, 69: true, 117: true}

type iface struct {
	index  string
	name   string
	descr  string
	alias  string
	typ    int64
	mac    string
	admin  int64
	oper   int64
	speedM int64
	ips    []string
}

// collectInterfaces walks IF-MIB (+ifXTable). Without full only the
// columns status checks need are fetched.
func collectInterfaces(s session, d *device, full bool) (map[string]*iface, error) {
	types, err := walkColumn(s, oidIfType)
	if err != nil || len(types) == 0 {
		return nil, err
	}
	out := map[string]*iface{}
	for idx, v := range types {
		t, _ := num(v)
		out[idx] = &iface{index: idx, typ: t}
	}
	cols := []string{oidIfAdminStatus, oidIfOperStatus, oidIfAlias, oidIfName, oidIfDescr}
	if full {
		cols = append(cols, oidIfPhysAddress, oidIfHighSpeed)
	}
	for _, col := range cols {
		vals, err := walkColumn(s, col)
		if err != nil {
			continue // ifXTable is optional
		}
		for idx, v := range vals {
			i := out[idx]
			if i == nil {
				continue
			}
			switch col {
			case oidIfDescr:
				i.descr = str(v)
			case oidIfName:
				i.name = str(v)
			case oidIfAlias:
				i.alias = str(v)
			case oidIfPhysAddress:
				i.mac = mac(v)
			case oidIfAdminStatus:
				i.admin, _ = num(v)
			case oidIfOperStatus:
				i.oper, _ = num(v)
			case oidIfHighSpeed:
				i.speedM, _ = num(v)
			}
		}
	}
	macs := map[string]bool{}
	for _, i := range out {
		if i.name == "" {
			i.name = i.descr
		}
		if i.name == "" {
			i.name = "if" + i.index
		}
		if i.mac != "" && !macs[i.mac] {
			macs[i.mac] = true
			d.ifaceMAC = append(d.ifaceMAC, i.mac)
		}
	}
	sort.Strings(d.ifaceMAC)
	return out, nil
}

// collectIPs maps IP-MIB addresses to interfaces and fills the record's
// interfaces and IPs.
func collectIPs(s session, d *device, ifs map[string]*iface) error {
	addrs := map[string]string{} // ip -> ifIndex
	if v4, err := walkColumn(s, oidIPAdEntIfIndex); err == nil {
		for idx, v := range v4 {
			if a, err := netip.ParseAddr(idx); err == nil {
				n, _ := num(v)
				addrs[a.String()] = strconv.FormatInt(n, 10)
			}
		}
	}
	if all, err := walkColumn(s, oidIPAddressIfIndex); err == nil {
		// ipAddressTable also lists broadcast addresses: keep unicast only
		// (entries without a type column are kept).
		types, _ := walkColumn(s, oidIPAddressType)
		for idx, v := range all {
			if tv, ok := types[idx]; ok {
				if n, _ := num(tv); n != 1 {
					continue
				}
			}
			if a, ok := parseInetAddressIndex(idx); ok {
				n, _ := num(v)
				addrs[a.String()] = strconv.FormatInt(n, 10)
			}
		}
	}
	ips := make([]string, 0, len(addrs))
	for ip, ifIdx := range addrs {
		a, _ := netip.ParseAddr(ip)
		if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
			continue
		}
		ips = append(ips, ip)
		if i := ifs[ifIdx]; i != nil {
			i.ips = append(i.ips, ip)
		}
	}
	sort.Strings(ips)
	d.rec.IPs = ips

	idxs := make([]string, 0, len(ifs))
	for idx := range ifs {
		idxs = append(idxs, idx)
	}
	sort.Slice(idxs, func(a, b int) bool { return atoi(idxs[a]) < atoi(idxs[b]) })
	for _, idx := range idxs {
		i := ifs[idx]
		if i.typ == 24 { // softwareLoopback
			continue
		}
		if len(i.ips) == 0 && (i.mac == "" || !listedIfTypes[i.typ]) {
			continue
		}
		sort.Strings(i.ips)
		d.rec.Interfaces = append(d.rec.Interfaces, protocol.Interface{Name: i.name, MAC: i.mac, IPs: i.ips})
		if len(d.rec.Interfaces) >= 512 {
			break
		}
	}
	return nil
}

// parseInetAddressIndex decodes "<type>.<len>.<bytes...>" (ipAddressTable).
func parseInetAddressIndex(idx string) (netip.Addr, bool) {
	parts := strings.Split(idx, ".")
	if len(parts) < 2 {
		return netip.Addr{}, false
	}
	typ, n := atoi(parts[0]), atoi(parts[1])
	if (typ != 1 && typ != 2) || len(parts) != 2+n || (n != 4 && n != 16) {
		return netip.Addr{}, false
	}
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		v := atoi(parts[2+i])
		if v < 0 || v > 255 {
			return netip.Addr{}, false
		}
		b[i] = byte(v)
	}
	a, ok := netip.AddrFromSlice(b)
	return a.Unmap(), ok
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}

// collectEntity takes model, serial, manufacturer and firmware from the
// chassis entry of ENTITY-MIB (class 3), else the first entry with a serial.
func collectEntity(s session, d *device) error {
	classes, err := walkColumn(s, oidEntPhysClass)
	if err != nil || len(classes) == 0 {
		return err
	}
	idxs := make([]string, 0, len(classes))
	for idx := range classes {
		idxs = append(idxs, idx)
	}
	sort.Slice(idxs, func(a, b int) bool { return atoi(idxs[a]) < atoi(idxs[b]) })
	pick := ""
	for _, idx := range idxs {
		if c, _ := num(classes[idx]); c == 3 { // chassis
			pick = idx
			break
		}
	}
	if pick == "" {
		serials, _ := walkColumn(s, oidEntPhysSerial)
		for _, idx := range idxs {
			if str(serials[idx]) != "" {
				pick = idx
				break
			}
		}
	}
	if pick == "" {
		return nil
	}
	v, err := s.Get(oidEntPhysSerial+"."+pick, oidEntPhysModelName+"."+pick, oidEntPhysMfgName+"."+pick,
		oidEntPhysSwRev+"."+pick, oidEntPhysHwRev+"."+pick, oidEntPhysDescr+"."+pick)
	if err != nil {
		return err
	}
	if sn := str(v[oidEntPhysSerial+"."+pick]); sn != "" {
		d.rec.Serial = sn
	}
	if m := str(v[oidEntPhysModelName+"."+pick]); m != "" {
		d.rec.Model = m
	} else if m := str(v[oidEntPhysDescr+"."+pick]); m != "" && d.rec.Model == "" {
		d.rec.Model = truncate(m, 100)
	}
	if mfg := str(v[oidEntPhysMfgName+"."+pick]); mfg != "" && d.rec.Vendor == "" {
		d.rec.Vendor = mfg
	}
	if sw := str(v[oidEntPhysSwRev+"."+pick]); sw != "" && d.rec.OSVersion == "" {
		d.rec.OSVersion = sw
	}
	setAttr(d.rec.Attributes, "hardware_revision", str(v[oidEntPhysHwRev+"."+pick]))
	return nil
}

// collectLLDP reads the local chassis id and the remote neighbour table.
func collectLLDP(s session, d *device, ifs map[string]*iface) error {
	loc, err := s.Get(oidLldpLocChassisIDSubtype, oidLldpLocChassisID)
	if err == nil {
		if st, _ := num(loc[oidLldpLocChassisIDSubtype]); st == 4 {
			if m := mac(loc[oidLldpLocChassisID]); m != "" && !containsStr(d.ifaceMAC, m) {
				d.ifaceMAC = append(d.ifaceMAC, m)
			}
		}
	}
	subtypes, err := walkColumn(s, oidLldpRemChassisIDSubtype)
	if err != nil || len(subtypes) == 0 {
		return err
	}
	ids, _ := walkColumn(s, oidLldpRemChassisID)
	ports, _ := walkColumn(s, oidLldpRemPortID)
	names, _ := walkColumn(s, oidLldpRemSysName)
	keys := make([]string, 0, len(subtypes))
	for k := range subtypes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var summary []string
	for _, k := range keys {
		n := lldpNeighbor{sysName: str(names[k]), portID: str(ports[k])}
		if st, _ := num(subtypes[k]); st == 4 {
			n.chassisID = mac(ids[k])
		} else {
			n.chassisID = str(ids[k])
		}
		// index = timeMark.localPortNum.remIndex
		if parts := strings.Split(k, "."); len(parts) == 3 {
			n.localPort = parts[1]
			if i := ifs[parts[1]]; i != nil {
				n.localPort = i.name
			}
		}
		d.lldp = append(d.lldp, n)
		label := n.sysName
		if label == "" {
			label = n.chassisID
		}
		summary = append(summary, n.localPort+"→"+label)
	}
	if len(summary) > 0 {
		d.rec.Attributes["lldp_neighbors"] = truncate(strings.Join(summary, ", "), 1000)
	}
	return nil
}

// guessGeneric derives type and OS from sysDescr for devices without a profile.
func guessGeneric(descr string) (typ, os string) {
	l := strings.ToLower(descr)
	switch {
	case strings.Contains(l, "windows"):
		return "server", "Windows"
	case strings.Contains(l, "linux"):
		return "server", "Linux"
	case strings.Contains(l, "freebsd"):
		return "server", "FreeBSD"
	case strings.Contains(l, "vmware esxi"):
		return "hypervisor", "VMware ESXi"
	case strings.Contains(l, "printer") || strings.Contains(l, "jetdirect"):
		return "printer", ""
	case strings.Contains(l, "router"):
		return "router", ""
	case strings.Contains(l, "access point") || strings.Contains(l, "unifi ap"):
		return "access_point", ""
	case strings.Contains(l, "switch"):
		return "switch", ""
	}
	return "other", ""
}
