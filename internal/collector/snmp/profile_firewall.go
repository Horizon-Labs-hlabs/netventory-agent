package snmp

import (
	"regexp"
	"strings"
)

// Vendor MIB objects for firewall facts.
const (
	oidFortiSerial   = "1.3.6.1.4.1.12356.100.1.1.1.0" // FORTINET-CORE-MIB fnSysSerial
	oidFortiVersion  = "1.3.6.1.4.1.12356.101.4.1.1.0" // FORTINET-FORTIGATE-MIB fgSysVersion
	oidPanSwVersion  = "1.3.6.1.4.1.25461.2.1.2.1.1.0" // PAN-COMMON-MIB panSysSwVersion
	oidPanSerial     = "1.3.6.1.4.1.25461.2.1.2.1.3.0" // panSysSerialNumber
	oidSophosType    = "1.3.6.1.4.1.2604.5.1.1.2.0"    // SFOS-FIREWALL-MIB sfosDeviceType
	oidSophosVersion = "1.3.6.1.4.1.2604.5.1.1.3.0"    // sfosDeviceFWVersion
	oidSophosAppKey  = "1.3.6.1.4.1.2604.5.1.1.4.0"    // sfosDeviceAppKey
	oidJuniperModel  = "1.3.6.1.4.1.2636.3.1.2.0"      // JUNIPER-MIB jnxBoxDescr
	oidJuniperSerial = "1.3.6.1.4.1.2636.3.1.3.0"      // jnxBoxSerialNo
)

var versionRE = regexp.MustCompile(`\b\d+\.\d+(\.\d+)?([-_.][A-Za-z0-9]+)*\b`)

// profileFirewall identifies the vendor and reads serial/version from the
// vendor MIB where one is known; ENTITY-MIB (generic) covers the rest.
func profileFirewall(s session, d *device, ent int, descr string) error {
	d.rec.Type = "firewall"
	l := strings.ToLower(descr)
	switch {
	case ent == 12356:
		d.rec.Vendor = "Fortinet"
		d.rec.OS = "FortiOS"
		v, err := s.Get(oidFortiSerial, oidFortiVersion)
		if err != nil {
			return err
		}
		if sn := str(v[oidFortiSerial]); sn != "" {
			d.rec.Serial = sn
			d.rec.Model = fortiModel(sn, d.rec.Model)
		}
		if ver := str(v[oidFortiVersion]); ver != "" {
			// "v7.2.8,build1639,240313 (GA.M)"
			ver, _, _ = strings.Cut(ver, ",")
			d.rec.OSVersion = strings.TrimPrefix(ver, "v")
			d.rec.Attributes["firmware"] = str(v[oidFortiVersion])
		}
	case ent == 25461:
		d.rec.Vendor = "Palo Alto Networks"
		d.rec.OS = "PAN-OS"
		v, err := s.Get(oidPanSwVersion, oidPanSerial)
		if err != nil {
			return err
		}
		if sn := str(v[oidPanSerial]); sn != "" {
			d.rec.Serial = sn
		}
		if ver := str(v[oidPanSwVersion]); ver != "" {
			d.rec.OSVersion = ver
		}
	case ent == 2604 || ent == 21067:
		d.rec.Vendor = "Sophos"
		d.rec.OS = "Sophos Firewall OS"
		v, err := s.Get(oidSophosType, oidSophosVersion, oidSophosAppKey)
		if err != nil {
			return err
		}
		if m := str(v[oidSophosType]); m != "" {
			d.rec.Model = m
		}
		if ver := str(v[oidSophosVersion]); ver != "" {
			d.rec.OSVersion = ver
		}
		if k := str(v[oidSophosAppKey]); k != "" {
			d.rec.Attributes["appliance_key"] = k
			if d.rec.Serial == "" {
				d.rec.Serial = k
			}
		}
	case ent == 2636:
		d.rec.Vendor = "Juniper Networks"
		d.rec.OS = "Junos"
		v, err := s.Get(oidJuniperModel, oidJuniperSerial)
		if err != nil {
			return err
		}
		if m := str(v[oidJuniperModel]); m != "" {
			d.rec.Model = strings.TrimPrefix(m, "Juniper ")
		}
		if sn := str(v[oidJuniperSerial]); sn != "" {
			d.rec.Serial = sn
		}
	case strings.Contains(l, "pfsense"):
		d.rec.Vendor, d.rec.OS = "Netgate", "pfSense"
		d.rec.OSVersion = versionAfter(descr, "pfsense")
	case strings.Contains(l, "opnsense"):
		d.rec.Vendor, d.rec.OS = "Deciso", "OPNsense"
		d.rec.OSVersion = versionAfter(descr, "opnsense")
	case ent == 9:
		d.rec.Vendor = "Cisco"
		switch {
		case strings.Contains(l, "adaptive security appliance"):
			d.rec.OS = "Cisco ASA"
		case strings.Contains(l, "firepower"):
			d.rec.OS = "Cisco FTD"
		}
		if m := versionRE.FindString(descr); m != "" && d.rec.OSVersion == "" {
			d.rec.OSVersion = m
		}
	}
	if d.rec.Vendor == "" {
		d.rec.Vendor = vendorName(ent)
	}
	return nil
}

// fortiModel derives the model from the serial prefix (FGT60F… → FortiGate 60F)
// when ENTITY-MIB has nothing better.
func fortiModel(serial, current string) string {
	if current != "" {
		return current
	}
	if strings.HasPrefix(serial, "FG") && len(serial) > 6 {
		code := serial[2:6]
		code = strings.TrimPrefix(code, "T")
		return "FortiGate " + strings.TrimLeft(code, "0")
	}
	return current
}

// versionAfter finds the first version-like token after keyword in s.
func versionAfter(s, keyword string) string {
	i := strings.Index(strings.ToLower(s), keyword)
	if i < 0 {
		return ""
	}
	return versionRE.FindString(s[i:])
}
