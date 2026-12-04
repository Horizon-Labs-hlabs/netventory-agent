package snmp

import (
	"sort"
	"strconv"
	"strings"
)

// BRIDGE-MIB / Q-BRIDGE-MIB.
const (
	oidDot1dBaseNumPorts     = "1.3.6.1.2.1.17.1.2.0"
	oidDot1qNumVlans         = "1.3.6.1.2.1.17.7.1.1.4.0"
	oidDot1qVlanStaticName   = "1.3.6.1.2.1.17.7.1.4.3.1.1"
	oidDot1qVlanCurrentEgr   = "1.3.6.1.2.1.17.7.1.4.2.1.4" // fallback for VLAN ids
	ifStatusUp, ifStatusDown = 1, 2
)

// profileSwitch adds port and VLAN facts and flags ports that are
// administratively up, described (ifAlias set) but have no link.
func profileSwitch(s session, d *device, ifs map[string]*iface) error {
	d.rec.Type = "switch"
	v, err := s.Get(oidDot1dBaseNumPorts, oidDot1qNumVlans)
	if err != nil {
		return err
	}
	if n, ok := num(v[oidDot1dBaseNumPorts]); ok {
		d.rec.Attributes["bridge_ports"] = strconv.FormatInt(n, 10)
	}
	vlans := map[int]string{}
	if names, err := walkColumn(s, oidDot1qVlanStaticName); err == nil {
		for idx, n := range names {
			if id := atoi(idx); id > 0 {
				vlans[id] = str(n)
			}
		}
	}
	if len(vlans) == 0 {
		if cur, err := s.Walk(oidDot1qVlanCurrentEgr); err == nil {
			for _, p := range cur {
				// index = timeMark.vlanIndex
				parts := strings.Split(strings.TrimPrefix(p.Name, oidDot1qVlanCurrentEgr+"."), ".")
				if id := atoi(parts[len(parts)-1]); id > 0 {
					vlans[id] = ""
				}
			}
		}
	}
	if len(vlans) > 0 {
		ids := make([]int, 0, len(vlans))
		for id := range vlans {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = strconv.Itoa(id)
			if n := vlans[id]; n != "" && n != parts[i] {
				parts[i] += "(" + n + ")"
			}
		}
		d.rec.Attributes["vlan_count"] = strconv.Itoa(len(ids))
		d.rec.Attributes["vlans"] = truncate(strings.Join(parts, ","), 2000)
	} else if n, ok := num(v[oidDot1qNumVlans]); ok {
		d.rec.Attributes["vlan_count"] = strconv.FormatInt(n, 10)
	}

	total, up := 0, 0
	var down []string
	for _, i := range ifs {
		if !ethernetIfTypes[i.typ] {
			continue
		}
		total++
		if i.oper == ifStatusUp {
			up++
		} else if i.admin == ifStatusUp && i.oper == ifStatusDown && i.alias != "" {
			down = append(down, i.name+" ("+i.alias+")")
		}
	}
	if total > 0 {
		d.rec.Attributes["port_count"] = strconv.Itoa(total)
		d.details["ports_total"] = total
		d.details["ports_up"] = up
	}
	if len(down) > 0 {
		sort.Strings(down)
		d.details["ports_down"] = down
		d.warnf("%d described port(s) without link: %s", len(down), strings.Join(capList(down, 3), ", "))
	}
	return nil
}
