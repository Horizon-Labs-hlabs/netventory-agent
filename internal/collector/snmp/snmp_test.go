package snmp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// lab builds a collector whose hosts are served by walk fixtures.
func lab(t *testing.T, opts map[string]string, fixtures map[string]string) *Collector {
	t.Helper()
	hosts := make([]string, 0, len(fixtures))
	for h := range fixtures {
		hosts = append(hosts, h)
	}
	if opts == nil {
		opts = map[string]string{}
	}
	if opts["hosts"] == "" {
		opts["hosts"] = strings.Join(hosts, ",")
	}
	c, err := newCollector(protocol.Source{ID: "s", Kind: protocol.KindSNMP, Options: opts, Secret: map[string]string{"community": "s3cret"}}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	sessions := map[string]*mockSession{}
	for h, f := range fixtures {
		if f != "" {
			sessions[h] = loadFixture(t, f)
		}
	}
	c.dial = func(_ context.Context, host string) (session, error) {
		if s, ok := sessions[host]; ok {
			return s, nil
		}
		return nil, errors.New("request timeout")
	}
	return c
}

func byID(recs []protocol.Record) map[string]protocol.Record {
	m := map[string]protocol.Record{}
	for _, r := range recs {
		m[r.ExternalID] = r
	}
	return m
}

func statusByID(sts []protocol.Status) map[string]protocol.Status {
	m := map[string]protocol.Status{}
	for _, s := range sts {
		m[s.ExternalID] = s
	}
	return m
}

func TestLabInventoryAndStatus(t *testing.T) {
	c := lab(t, nil, map[string]string{
		"192.168.1.20": "synology.walk",
		"192.168.1.21": "qnap.walk",
		"10.0.0.2":     "switch.walk",
		"10.0.0.1":     "fortigate.walk",
	})
	ctx := context.Background()
	recs, err := c.Inventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m := byID(recs)
	if len(m) != 4 {
		t.Fatalf("expected 4 records, got %v", recs)
	}

	syn := m["2080PDN123456"]
	if syn.Type != "storage" || syn.Vendor != "Synology" || syn.Model != "DS920+" || syn.OS != "DSM" || syn.OSVersion != "7.2-64570" || syn.Name != "nas01" {
		t.Errorf("synology: %+v", syn)
	}
	if syn.Attributes["snmp_profile"] != "synology" || syn.Attributes["disk_count"] != "2" || syn.Attributes["volumes"] != "Volume 1" {
		t.Errorf("synology attributes: %v", syn.Attributes)
	}
	if len(syn.IPs) != 1 || syn.IPs[0] != "192.168.1.20" || len(syn.Interfaces) != 1 || syn.Interfaces[0].MAC != "00:11:32:aa:bb:cc" || syn.Interfaces[0].Name != "eth0" {
		t.Errorf("synology interfaces: %+v %v", syn.Interfaces, syn.IPs)
	}

	qn := m["Q21AB12345"]
	if qn.Type != "storage" || qn.Vendor != "QNAP" || qn.Model != "TS-453D" || qn.OS != "QTS" || qn.OSVersion != "5.1.4.2596" || qn.Attributes["disk_count"] != "2" {
		t.Errorf("qnap: %+v", qn)
	}
	if strings.Join(qn.IPs, ",") != "192.168.1.21" { // link-local IPv6 is dropped
		t.Errorf("qnap IPs: %v", qn.IPs)
	}

	sw := m["4FX1234567"]
	if sw.Type != "switch" || sw.Model != "GS724Tv4" || sw.Vendor != "Netgear" || sw.OSVersion != "6.3.1.4" {
		t.Errorf("switch: %+v", sw)
	}
	if sw.Attributes["vlans"] != "1(default),10(servers)" || sw.Attributes["vlan_count"] != "2" || sw.Attributes["port_count"] != "3" || sw.Attributes["bridge_ports"] != "24" {
		t.Errorf("switch attributes: %v", sw.Attributes)
	}
	if len(sw.Relations) != 1 || sw.Relations[0].Type != "connected_to" || sw.Relations[0].TargetExternalID != "2080PDN123456" {
		t.Errorf("switch LLDP relations: %+v", sw.Relations)
	}
	if !strings.Contains(sw.Attributes["lldp_neighbors"], "0/1→nas01") {
		t.Errorf("lldp attribute: %q", sw.Attributes["lldp_neighbors"])
	}

	fw := m["FGT60FTK21000001"]
	if fw.Type != "firewall" || fw.Vendor != "Fortinet" || fw.OS != "FortiOS" || fw.OSVersion != "7.2.8" || fw.Model != "FortiGate 60F" {
		t.Errorf("fortigate: %+v", fw)
	}
	if len(fw.Relations) != 1 || fw.Relations[0].TargetExternalID != "4FX1234567" {
		t.Errorf("fortigate relations: %+v", fw.Relations)
	}
	if strings.Join(fw.IPs, ",") != "10.0.0.1,203.0.113.10" {
		t.Errorf("fortigate IPs: %v", fw.IPs)
	}

	sts, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sm := statusByID(sts)
	if s := sm["2080PDN123456"]; s.State != protocol.StateCrit || !strings.Contains(s.Summary, "Volume 1 degraded") || !strings.Contains(s.Summary, "Drive 2 warning") {
		t.Errorf("synology status: %+v", s)
	}
	if s := sm["Q21AB12345"]; s.State != protocol.StateWarn || !strings.Contains(s.Summary, "HDD3 SMART Warning") {
		t.Errorf("qnap status: %+v", s)
	}
	if s := sm["4FX1234567"]; s.State != protocol.StateWarn || !strings.Contains(s.Summary, "0/2 (uplink-firewall)") {
		t.Errorf("switch status: %+v", s)
	}
	if s := sm["FGT60FTK21000001"]; s.State != protocol.StateOK || s.Details["uptime"] != "1d 1h 0m" {
		t.Errorf("fortigate status: %+v", s)
	}

	tr, err := c.Test(ctx)
	if err != nil || !strings.Contains(tr.Message, "4/4 hosts answered") {
		t.Fatal(tr, err)
	}
}

func TestUnreachableHost(t *testing.T) {
	c := lab(t, nil, map[string]string{"10.0.0.1": "fortigate.walk", "10.0.0.9": ""})
	recs, err := c.Inventory(context.Background())
	if err == nil || len(recs) != 1 {
		t.Fatalf("partial failure must return the good records and an error: %v %v", recs, err)
	}
	// A host known from an earlier inventory that stops answering is critical.
	c.known["10.0.0.9"] = "old-serial"
	sts, _ := c.Status(context.Background())
	sm := statusByID(sts)
	if s := sm["old-serial"]; s.State != protocol.StateCrit || !strings.Contains(s.Summary, "not reachable") {
		t.Fatalf("%+v", sts)
	}
	if _, err := lab(t, nil, map[string]string{"10.0.0.9": ""}).Test(context.Background()); err == nil {
		t.Fatal("test must fail when nothing answers")
	}
}

func TestCustomProfileAndOverrides(t *testing.T) {
	c := lab(t, map[string]string{
		"profile":     "custom",
		"type":        "router",
		"vendor":      "ACME",
		"custom_oids": `[{"name":"location","oid":"1.3.6.1.2.1.1.6.0"},{"name":"if_names","oid":".1.3.6.1.2.1.31.1.1.1.1","mode":"walk"}]`,
	}, map[string]string{"10.0.0.2": "switch.walk"})
	recs, err := c.Inventory(context.Background())
	if err != nil || len(recs) != 1 {
		t.Fatal(recs, err)
	}
	r := recs[0]
	if r.Type != "router" || r.Vendor != "ACME" || r.Attributes["location"] != "Server room" || r.Attributes["if_names"] != "1=0/1; 2=0/2; 3=0/3" {
		t.Fatalf("%+v", r)
	}
	if r.Attributes["snmp_profile"] != "custom" {
		t.Fatal(r.Attributes)
	}
}

func TestOptionValidation(t *testing.T) {
	good := map[string]string{"hosts": "10.0.0.1; switch.lan"}
	bad := []struct {
		opts, sec map[string]string
	}{
		{map[string]string{}, map[string]string{"community": "x"}},
		{map[string]string{"hosts": "bad host!"}, map[string]string{"community": "x"}},
		{good, map[string]string{}},
		{map[string]string{"hosts": "10.0.0.1", "version": "1"}, map[string]string{"community": "x"}},
		{map[string]string{"hosts": "10.0.0.1", "profile": "magic"}, map[string]string{"community": "x"}},
		{map[string]string{"hosts": "10.0.0.1", "profile": "custom"}, map[string]string{"community": "x"}},
		{map[string]string{"hosts": "10.0.0.1", "custom_oids": `[{"name":"x","oid":"abc"}]`}, map[string]string{"community": "x"}},
		{map[string]string{"hosts": "10.0.0.1", "type": "spaceship"}, map[string]string{"community": "x"}},
		{map[string]string{"hosts": "10.0.0.1", "port": "0"}, map[string]string{"community": "x"}},
		{map[string]string{"hosts": "10.0.0.1", "version": "3"}, map[string]string{}},
		{map[string]string{"hosts": "10.0.0.1", "version": "3"}, map[string]string{"v3_user": "u", "v3_auth_proto": "sha256", "v3_auth_pass": "short"}},
		{map[string]string{"hosts": "10.0.0.1", "version": "3"}, map[string]string{"v3_user": "u", "v3_priv_proto": "aes", "v3_priv_pass": "longenough"}},
		{map[string]string{"hosts": "10.0.0.1", "version": "3"}, map[string]string{"v3_user": "u", "v3_auth_proto": "sha256", "v3_auth_pass": "longenough", "v3_priv_proto": "rot13", "v3_priv_pass": "longenough"}},
	}
	for i, b := range bad {
		if _, err := New(protocol.Source{Options: b.opts, Secret: b.sec}, quiet); err == nil {
			t.Errorf("case %d must be rejected", i)
		}
	}
	c, err := newCollector(protocol.Source{Options: map[string]string{"hosts": "10.0.0.1\n10.0.0.1 ", "version": "3"}, Targets: []string{"10.1.0.0/30"},
		Secret: map[string]string{"v3_user": "u", "v3_auth_proto": "SHA512", "v3_auth_pass": "longenough", "v3_priv_proto": "AES256", "v3_priv_pass": "longenough"}}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.hosts, ",") != "10.0.0.1,10.1.0.1,10.1.0.2" || c.params.usm.AuthenticationPassphrase != "longenough" {
		t.Fatal(c.hosts)
	}
	for _, w := range c.warnings {
		if strings.Contains(w, "longenough") {
			t.Fatal("secret in warning")
		}
	}
	if _, err := parseHosts("", []string{"10.0.0.0/16"}); err == nil {
		t.Fatal("large SNMP target must be rejected")
	}
}

func TestHelpers(t *testing.T) {
	if enterprise(".1.3.6.1.4.1.12356.101.1.624") != 12356 || enterprise("1.3.6.1.2.1") != 0 {
		t.Fatal("enterprise")
	}
	if a, ok := parseInetAddressIndex("1.4.10.0.0.1"); !ok || a.String() != "10.0.0.1" {
		t.Fatal(a, ok)
	}
	if formatUptime(8640000) != "1d 0h 0m" {
		t.Fatal(formatUptime(8640000))
	}
	if bytesToString([]byte{0, 0x11, 0x32}) != "00:11:32" || bytesToString([]byte("abc\x00")) != "abc" {
		t.Fatal("bytesToString")
	}
	if versionAfter("pfSense fw.lan 2.7.2-RELEASE FreeBSD 14.0-CURRENT amd64", "pfsense") != "2.7.2-RELEASE" {
		t.Fatal(versionAfter("pfSense fw.lan 2.7.2-RELEASE FreeBSD 14.0-CURRENT amd64", "pfsense"))
	}
}
