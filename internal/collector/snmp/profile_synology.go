package snmp

import (
	"strconv"
	"strings"
)

// SYNOLOGY-SYSTEM-MIB, -DISK-MIB, -RAID-MIB (enterprise 6574).
const (
	oidSynoSystemStatus = "1.3.6.1.4.1.6574.1.1.0"
	oidSynoTemperature  = "1.3.6.1.4.1.6574.1.2.0"
	oidSynoPowerStatus  = "1.3.6.1.4.1.6574.1.3.0"
	oidSynoSystemFan    = "1.3.6.1.4.1.6574.1.4.1.0"
	oidSynoCPUFan       = "1.3.6.1.4.1.6574.1.4.2.0"
	oidSynoModel        = "1.3.6.1.4.1.6574.1.5.1.0"
	oidSynoSerial       = "1.3.6.1.4.1.6574.1.5.2.0"
	oidSynoVersion      = "1.3.6.1.4.1.6574.1.5.3.0"
	oidSynoUpgrade      = "1.3.6.1.4.1.6574.1.5.4.0"

	oidSynoDiskID     = "1.3.6.1.4.1.6574.2.1.1.2"
	oidSynoDiskModel  = "1.3.6.1.4.1.6574.2.1.1.3"
	oidSynoDiskStatus = "1.3.6.1.4.1.6574.2.1.1.5"
	oidSynoDiskTemp   = "1.3.6.1.4.1.6574.2.1.1.6"
	oidSynoDiskHealth = "1.3.6.1.4.1.6574.2.1.1.13"

	oidSynoRaidName   = "1.3.6.1.4.1.6574.3.1.1.2"
	oidSynoRaidStatus = "1.3.6.1.4.1.6574.3.1.1.3"
	oidSynoRaidFree   = "1.3.6.1.4.1.6574.3.1.1.4"
	oidSynoRaidTotal  = "1.3.6.1.4.1.6574.3.1.1.5"
)

var synoDiskStatus = map[int64]string{1: "normal", 2: "initialized", 3: "not initialized", 4: "system partition failed", 5: "crashed"}
var synoDiskHealth = map[int64]string{1: "normal", 2: "warning", 3: "critical", 4: "failing"}
var synoRaidStatus = map[int64]string{1: "normal", 2: "repairing", 3: "migrating", 4: "expanding", 5: "deleting", 6: "creating",
	7: "syncing", 8: "parity checking", 9: "assembling", 10: "canceling", 11: "degraded", 12: "crashed", 13: "data scrubbing",
	14: "deploying", 15: "undeploying", 16: "mounting cache", 17: "unmounting cache", 18: "expanding (unfinished SHR)",
	19: "converting SHR to pool", 20: "migrating SHR1 to SHR2", 21: "unknown"}

func profileSynology(s session, d *device) error {
	d.rec.Type = "storage"
	d.rec.Vendor = "Synology"
	v, err := s.Get(oidSynoSystemStatus, oidSynoTemperature, oidSynoPowerStatus, oidSynoSystemFan, oidSynoCPUFan,
		oidSynoModel, oidSynoSerial, oidSynoVersion, oidSynoUpgrade)
	if err != nil {
		return err
	}
	if m := str(v[oidSynoModel]); m != "" {
		d.rec.Model = m
	}
	if sn := str(v[oidSynoSerial]); sn != "" {
		d.rec.Serial = sn
	}
	if ver := str(v[oidSynoVersion]); ver != "" {
		d.rec.OS = "DSM"
		d.rec.OSVersion = strings.TrimSpace(strings.TrimPrefix(ver, "DSM"))
	}
	if u, ok := num(v[oidSynoUpgrade]); ok && u == 1 {
		d.rec.Attributes["upgrade_available"] = "true"
		d.details["upgrade_available"] = true
	}
	if t, ok := num(v[oidSynoTemperature]); ok {
		d.details["temperature_c"] = t
	}
	if st, ok := num(v[oidSynoSystemStatus]); ok && st != 1 {
		d.critf("system status failed")
	}
	if st, ok := num(v[oidSynoPowerStatus]); ok && st != 1 {
		d.critf("power supply failed")
	}
	if st, ok := num(v[oidSynoSystemFan]); ok && st != 1 {
		d.warnf("system fan failed")
	}
	if st, ok := num(v[oidSynoCPUFan]); ok && st != 1 {
		d.warnf("CPU fan failed")
	}

	disks, _ := walkColumn(s, oidSynoDiskStatus)
	if len(disks) > 0 {
		ids, _ := walkColumn(s, oidSynoDiskID)
		models, _ := walkColumn(s, oidSynoDiskModel)
		temps, _ := walkColumn(s, oidSynoDiskTemp)
		health, _ := walkColumn(s, oidSynoDiskHealth)
		var list []map[string]any
		for _, idx := range sortedKeys(disks) {
			name := str(ids[idx])
			if name == "" {
				name = "disk " + idx
			}
			st, _ := num(disks[idx])
			entry := map[string]any{"name": name, "model": str(models[idx]), "status": label(synoDiskStatus, st)}
			if t, ok := num(temps[idx]); ok {
				entry["temperature_c"] = t
			}
			h, hasHealth := num(health[idx])
			if hasHealth {
				entry["health"] = label(synoDiskHealth, h)
			}
			switch {
			case st == 5 || (hasHealth && (h == 3 || h == 4)):
				d.critf("%s %s", name, firstNonNormal(label(synoDiskStatus, st), label(synoDiskHealth, h)))
			case st == 4 || (hasHealth && h == 2):
				d.warnf("%s %s", name, firstNonNormal(label(synoDiskStatus, st), label(synoDiskHealth, h)))
			}
			list = append(list, entry)
		}
		d.details["disks"] = list
		d.rec.Attributes["disk_count"] = strconv.Itoa(len(list))
	}

	raids, _ := walkColumn(s, oidSynoRaidStatus)
	if len(raids) > 0 {
		names, _ := walkColumn(s, oidSynoRaidName)
		free, _ := walkColumn(s, oidSynoRaidFree)
		total, _ := walkColumn(s, oidSynoRaidTotal)
		var list []map[string]any
		var vols []string
		for _, idx := range sortedKeys(raids) {
			name := str(names[idx])
			if name == "" {
				name = "raid " + idx
			}
			st, _ := num(raids[idx])
			entry := map[string]any{"name": name, "status": label(synoRaidStatus, st)}
			if f, ok := num(free[idx]); ok {
				entry["free_bytes"] = f
			}
			if t, ok := num(total[idx]); ok {
				entry["total_bytes"] = t
			}
			switch st {
			case 1, 13:
			case 11, 12:
				d.critf("%s %s", name, label(synoRaidStatus, st))
			default:
				d.warnf("%s %s", name, label(synoRaidStatus, st))
			}
			list = append(list, entry)
			vols = append(vols, name)
		}
		d.details["raids"] = list
		d.rec.Attributes["volumes"] = truncate(strings.Join(vols, ","), 1000)
	}
	return nil
}

func label(m map[int64]string, v int64) string {
	if s, ok := m[v]; ok {
		return s
	}
	return "status " + strconv.FormatInt(v, 10)
}

func firstNonNormal(a, b string) string {
	if a != "normal" && !strings.HasPrefix(a, "status 0") {
		return a
	}
	return b
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortIndexes(keys)
	return keys
}

// sortIndexes orders SNMP row indexes numerically component by component.
func sortIndexes(keys []string) {
	less := func(a, b string) bool {
		pa, pb := strings.Split(a, "."), strings.Split(b, ".")
		for i := 0; i < len(pa) && i < len(pb); i++ {
			x, y := atoi(pa[i]), atoi(pb[i])
			if x != y {
				return x < y
			}
		}
		return len(pa) < len(pb)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && less(keys[j], keys[j-1]); j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
}
