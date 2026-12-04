package netscan

import (
	"slices"
	"strings"
)

// osHint guesses the OS family from the reply TTL (initial TTL 64/128/255
// minus the hops on the way).
func osHint(ttl int) string {
	switch {
	case ttl <= 0:
		return ""
	case ttl <= 64:
		return "linux/unix"
	case ttl <= 128:
		return "windows"
	default:
		return "network-os"
	}
}

var vendorTypes = []struct {
	keywords []string
	typ      string
}{
	{[]string{"synology", "qnap", "netapp", "buffalo", "asustor", "terramaster"}, "storage"},
	{[]string{"brother", "canon", "seiko epson", "lexmark", "kyocera", "xerox", "ricoh", "konica", "sharp corp", "oki electric", "zebra"}, "printer"},
	{[]string{"fortinet", "sophos", "palo alto", "watchguard", "sonicwall", "check point", "barracuda", "lancom"}, "firewall"},
	{[]string{"yealink", "snom", "grandstream", "polycom", "gigaset", "avm audiovisuelles"}, "phone"},
	{[]string{"espressif", "tuya", "shelly", "allterco", "sonos", "signify", "philips lighting", "nest labs", "ecobee", "ring llc", "tp-link systems", "xiaomi", "amazon technologies", "google, inc"}, "iot"},
	{[]string{"ubiquiti", "ruckus", "aruba", "cambium", "mist systems", "engenius"}, "access_point"},
	{[]string{"mikrotik", "routerboard"}, "router"},
	{[]string{"cisco", "juniper", "arista", "netgear", "hewlett packard enterprise", "zyxel", "d-link", "extreme networks"}, "switch"},
	{[]string{"vmware", "proxmox"}, "vm"},
	{[]string{"raspberry pi"}, "server"},
	{[]string{"apple", "samsung", "huawei device", "oneplus", "motorola mobility"}, "client"},
}

// classify derives the asset type (and an OS where ports make it clear)
// from open ports, the MAC vendor and the TTL. Ports win over vendor
// because they reflect what the device actually does.
func classify(open []int, vendor string, ttl int) (typ, os string) {
	has := func(ps ...int) bool {
		for _, p := range ps {
			if slices.Contains(open, p) {
				return true
			}
		}
		return false
	}
	windows := ttl > 64 && ttl <= 128 && has(135, 445, 3389)
	if windows {
		os = "Windows"
	}
	switch {
	case has(9100, 515, 631) && !has(22, 3389, 445):
		return "printer", os
	case has(8006):
		return "hypervisor", os // Proxmox VE
	case has(6443):
		return "server", os // Kubernetes API
	}
	v := strings.ToLower(vendor)
	for _, vt := range vendorTypes {
		for _, k := range vt.keywords {
			if strings.Contains(v, k) {
				return vt.typ, os
			}
		}
	}
	switch {
	case windows && has(3389):
		return "server", os
	case windows:
		return "client", os
	case has(22, 3306, 5432, 1883) && ttl > 0 && ttl <= 64:
		return "server", os
	case has(5000, 5001, 548):
		return "storage", os
	}
	return "other", os
}
