package snmp

import (
	"strings"
)

// IANA private enterprise numbers of common network vendors.
var enterprises = map[int]string{
	9:     "Cisco",
	11:    "HPE",
	43:    "3Com",
	171:   "D-Link",
	311:   "Microsoft",
	674:   "Dell",
	890:   "Zyxel",
	1916:  "Extreme Networks",
	1991:  "Brocade",
	2011:  "Huawei",
	2604:  "Sophos",
	2620:  "Check Point",
	2636:  "Juniper Networks",
	3097:  "WatchGuard",
	3375:  "F5",
	4413:  "Ubiquiti",
	4526:  "Netgear",
	6486:  "Alcatel-Lucent",
	6574:  "Synology",
	6876:  "VMware",
	8741:  "SonicWall",
	11863: "TP-Link",
	12356: "Fortinet",
	14823: "Aruba",
	14988: "MikroTik",
	21067: "Sophos",
	24681: "QNAP",
	25461: "Palo Alto Networks",
	25506: "H3C",
	30065: "Arista Networks",
	41112: "Ubiquiti",
	47196: "Ruckus",
	55062: "QNAP",
}

func vendorName(ent int) string { return enterprises[ent] }

// firewallEnterprises are vendors whose SNMP agents are firewalls.
var firewallEnterprises = map[int]bool{12356: true, 2604: true, 21067: true, 25461: true, 3097: true, 8741: true, 2620: true}

// switchEnterprises usually identify switches when BRIDGE-MIB is present.
var switchEnterprises = map[int]bool{9: true, 11: true, 43: true, 171: true, 890: true, 1916: true, 1991: true, 2011: true, 2636: true,
	4413: true, 4526: true, 6486: true, 11863: true, 14823: true, 25506: true, 30065: true}

// Probe OIDs for vendor MIBs that the sysObjectID does not reveal (Synology
// and many QNAP models report net-snmp's Linux sysObjectID).
const (
	probeSynology = "1.3.6.1.4.1.6574.1.5.1.0"   // SYNOLOGY-SYSTEM-MIB modelName
	probeQNAPOld  = "1.3.6.1.4.1.24681.1.2.12.0" // NAS-MIB modelName
	probeQNAPNew  = "1.3.6.1.4.1.55062.1.12.3.0" // QTS-MIB systemModel
	probeBridge   = "1.3.6.1.2.1.17.1.2.0"       // BRIDGE-MIB dot1dBaseNumPorts
)

// detectProfile chooses a profile from sysObjectID, sysDescr and probes.
func detectProfile(s session, ent int, descr string) string {
	l := strings.ToLower(descr)
	switch {
	case ent == 6574:
		return profSynology
	case ent == 24681 || ent == 55062:
		return profQNAP
	case firewallEnterprises[ent]:
		return profFirewall
	case strings.Contains(l, "pfsense") || strings.Contains(l, "opnsense"):
		return profFirewall
	case ent == 9 && (strings.Contains(l, "adaptive security appliance") || strings.Contains(l, "firepower")):
		return profFirewall
	case ent == 2636 && strings.Contains(l, "srx"):
		return profFirewall
	}
	v, err := s.Get(probeSynology, probeQNAPOld, probeQNAPNew, probeBridge)
	if err != nil {
		return profGeneric
	}
	if _, ok := v[probeSynology]; ok {
		return profSynology
	}
	_, old := v[probeQNAPOld]
	_, neu := v[probeQNAPNew]
	if old || neu {
		return profQNAP
	}
	if n, ok := num(v[probeBridge]); ok && n > 0 && (switchEnterprises[ent] || strings.Contains(l, "switch") || (n >= 8 && !strings.Contains(l, "linux"))) {
		return profSwitch
	}
	return profGeneric
}
