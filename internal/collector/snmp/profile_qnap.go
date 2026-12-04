package snmp

import (
	"strconv"
	"strings"
)

// QNAP NAS-MIB (enterprise 24681; systemInfo and systemInfoEx) and the
// newer QTS-MIB (enterprise 55062) for model/serial/firmware.
const (
	oidQNAPModel     = "1.3.6.1.4.1.24681.1.2.12.0"
	oidQNAPHostName  = "1.3.6.1.4.1.24681.1.2.13.0"
	oidQNAPModelEx   = "1.3.6.1.4.1.24681.1.3.12.0"
	oidQNAPSysTemp   = "1.3.6.1.4.1.24681.1.3.6.0" // systemTemperatureEX (integer °C)
	oidQTSModel      = "1.3.6.1.4.1.55062.1.12.3.0"
	oidQTSHostname   = "1.3.6.1.4.1.55062.1.12.4.0"
	oidQTSSerial     = "1.3.6.1.4.1.55062.1.12.5.0"
	oidQTSFirmware   = "1.3.6.1.4.1.55062.1.12.6.0"
	oidQTSUpgrade    = "1.3.6.1.4.1.55062.1.12.7.0"
	oidQTSSysTemp    = "1.3.6.1.4.1.55062.1.12.11.0"
	oidQNAPHdDescr   = "1.3.6.1.4.1.24681.1.2.11.1.2"
	oidQNAPHdTemp    = "1.3.6.1.4.1.24681.1.2.11.1.3"
	oidQNAPHdStatus  = "1.3.6.1.4.1.24681.1.2.11.1.4"
	oidQNAPHdModel   = "1.3.6.1.4.1.24681.1.2.11.1.5"
	oidQNAPHdSmart   = "1.3.6.1.4.1.24681.1.2.11.1.7"
	oidQNAPVolDescr  = "1.3.6.1.4.1.24681.1.2.17.1.2"
	oidQNAPVolStatus = "1.3.6.1.4.1.24681.1.2.17.1.6"
	qnapHdReady      = 0
	qnapHdNoDisk     = -5
)

// NAS-MIB hdStatus: ready(0), noDisk(-5), invalid(-6), rwError(-9), unknown(-4).
var qnapHdStatus = map[int64]string{0: "ready", -4: "unknown", -5: "no disk", -6: "invalid", -9: "read/write error"}

func profileQNAP(s session, d *device) error {
	d.rec.Type = "storage"
	d.rec.Vendor = "QNAP"
	v, err := s.Get(oidQNAPModel, oidQNAPHostName, oidQNAPModelEx, oidQNAPSysTemp, oidQTSModel, oidQTSHostname,
		oidQTSSerial, oidQTSFirmware, oidQTSUpgrade, oidQTSSysTemp)
	if err != nil {
		return err
	}
	for _, o := range []string{oidQTSModel, oidQNAPModelEx, oidQNAPModel} {
		if m := str(v[o]); m != "" {
			d.rec.Model = m
			break
		}
	}
	if sn := str(v[oidQTSSerial]); sn != "" {
		d.rec.Serial = sn
	}
	if fw := str(v[oidQTSFirmware]); fw != "" {
		d.rec.OS = "QTS"
		if strings.Contains(strings.ToLower(d.rec.Attributes["sys_descr"]), "quts") {
			d.rec.OS = "QuTS hero"
		}
		d.rec.OSVersion = fw
	}
	if d.sysName == "" {
		for _, o := range []string{oidQTSHostname, oidQNAPHostName} {
			if h := str(v[o]); h != "" {
				d.sysName, d.rec.Name, d.rec.Hostname = h, h, h
				break
			}
		}
	}
	if u, ok := num(v[oidQTSUpgrade]); ok && u == 1 {
		d.rec.Attributes["upgrade_available"] = "true"
		d.details["upgrade_available"] = true
	}
	for _, o := range []string{oidQTSSysTemp, oidQNAPSysTemp} {
		if t, ok := num(v[o]); ok {
			d.details["temperature_c"] = t
			break
		}
	}

	status, _ := walkColumn(s, oidQNAPHdStatus)
	if len(status) > 0 {
		descr, _ := walkColumn(s, oidQNAPHdDescr)
		models, _ := walkColumn(s, oidQNAPHdModel)
		temps, _ := walkColumn(s, oidQNAPHdTemp)
		smart, _ := walkColumn(s, oidQNAPHdSmart)
		var list []map[string]any
		for _, idx := range sortedKeys(status) {
			st, _ := num(status[idx])
			if st == qnapHdNoDisk {
				continue
			}
			name := str(descr[idx])
			if name == "" {
				name = "HDD" + idx
			}
			sm := str(smart[idx])
			entry := map[string]any{"name": name, "model": str(models[idx]), "status": label(qnapHdStatus, st), "smart": sm}
			if t := str(temps[idx]); t != "" {
				entry["temperature"] = t
			}
			switch smartLevel(sm) {
			case 2:
				d.critf("%s SMART %s", name, sm)
			case 1:
				d.warnf("%s SMART %s", name, sm)
			}
			switch st {
			case qnapHdReady:
			case -6, -9:
				d.critf("%s %s", name, label(qnapHdStatus, st))
			default:
				d.warnf("%s %s", name, label(qnapHdStatus, st))
			}
			list = append(list, entry)
		}
		d.details["disks"] = list
		d.rec.Attributes["disk_count"] = strconv.Itoa(len(list))
	}

	vols, _ := walkColumn(s, oidQNAPVolStatus)
	if len(vols) > 0 {
		descr, _ := walkColumn(s, oidQNAPVolDescr)
		var list []map[string]any
		var names []string
		for _, idx := range sortedKeys(vols) {
			name := str(descr[idx])
			if name == "" {
				name = "volume " + idx
			}
			st := str(vols[idx])
			list = append(list, map[string]any{"name": name, "status": st})
			names = append(names, name)
			switch volumeLevel(st) {
			case 2:
				d.critf("%s %s", name, st)
			case 1:
				d.warnf("%s %s", name, st)
			}
		}
		d.details["volumes"] = list
		d.rec.Attributes["volumes"] = truncate(strings.Join(names, ","), 1000)
	}
	return nil
}

// smartLevel: 0 ok, 1 warn, 2 crit.
func smartLevel(s string) int {
	l := strings.ToLower(strings.TrimSpace(s))
	switch {
	case l == "" || l == "good" || l == "normal" || l == "ok" || l == "--":
		return 0
	case strings.Contains(l, "warn"):
		return 1
	case strings.Contains(l, "abnormal") || strings.Contains(l, "bad") || strings.Contains(l, "error") || strings.Contains(l, "fail"):
		return 2
	}
	return 1
}

// volumeLevel: 0 ok, 1 warn, 2 crit.
func volumeLevel(s string) int {
	l := strings.ToLower(strings.TrimSpace(s))
	switch {
	case l == "" || l == "ready" || l == "normal" || l == "good":
		return 0
	case strings.Contains(l, "degrad") || strings.Contains(l, "crash") || strings.Contains(l, "error") ||
		strings.Contains(l, "fail") || strings.Contains(l, "not active") || strings.Contains(l, "unmount") || strings.Contains(l, "read only"):
		return 2
	}
	return 1 // rebuilding, synchronizing, checking, unknown wording
}
