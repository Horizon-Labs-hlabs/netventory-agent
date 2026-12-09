package netscan

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

func TestExpandTargets(t *testing.T) {
	a, err := expandTargets([]string{"10.0.0.0/30", "10.0.0.8/29", "10.0.0.20"}, "10.0.0.10;\n10.0.0.12/31")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range a {
		got = append(got, x.String())
	}
	want := "10.0.0.1,10.0.0.2,10.0.0.9,10.0.0.11,10.0.0.14,10.0.0.20"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %v", got)
	}
	if a, err := expandTargets([]string{"192.168.0.0/16"}, ""); err != nil || len(a) != 65534 {
		t.Fatal(len(a), err)
	}
	if a, _ := expandTargets([]string{"10.1.1.0/31"}, ""); len(a) != 2 {
		t.Fatal("/31 has two usable addresses", a)
	}
	for _, bad := range [][]string{{"10.0.0.0/15"}, {"fd00::/64"}, {"nonsense"}, {"224.0.0.0/24"}, {}} {
		if _, err := expandTargets(bad, ""); err == nil {
			t.Errorf("%v must be rejected", bad)
		}
	}
	if _, err := expandTargets([]string{"10.0.0.0/24"}, "bogus"); err == nil {
		t.Error("invalid exclude must be rejected")
	}
}

func TestParsePorts(t *testing.T) {
	p, err := parsePorts("443; 22\n8000-8002 22")
	if err != nil || len(p) != 5 || p[0] != 22 || p[4] != 8002 {
		t.Fatal(p, err)
	}
	if p, _ := parsePorts(""); len(p) != len(commonPorts) {
		t.Fatal("default must be common")
	}
	if p, _ := parsePorts("none"); p != nil {
		t.Fatal(p)
	}
	for _, bad := range []string{"0", "70000", "10-5", "x", "1-2000"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestParseProcARP(t *testing.T) {
	in := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         00:11:32:aa:bb:cc     *        eth0
192.168.1.5      0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.7      0x1         0x2         DA:A1:19:00:00:01     *        wlan0
`
	m := parseProcARP(strings.NewReader(in))
	if len(m) != 2 {
		t.Fatal(m)
	}
	n := m[netip.MustParseAddr("192.168.1.1")]
	if n.MAC.String() != "00:11:32:aa:bb:cc" || n.Iface != "eth0" {
		t.Fatal(n)
	}
}

func TestBuildRecord(t *testing.T) {
	mac, _ := net.ParseMAC("00:11:32:AA:BB:CC")
	h := &host{addr: netip.MustParseAddr("192.168.1.10"), alive: true, method: "icmp", ttl: 64, open: []int{22, 443, 5001},
		names: []string{"nas.lan.example"}, neigh: &neighbor{MAC: mac, Iface: "eth0"}}
	r := buildRecord(h)
	if r.ExternalID != "00:11:32:aa:bb:cc" || r.Hostname != "nas" || r.FQDN != "nas.lan.example" || r.Type != "storage" {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(strings.ToLower(r.Vendor), "synology") || r.Attributes["open_ports"] != "22,443,5001" || r.Attributes["os_hint"] != "linux/unix" {
		t.Fatalf("%+v", r.Attributes)
	}
	if len(r.Interfaces) != 1 || r.Interfaces[0].MAC != "00:11:32:aa:bb:cc" {
		t.Fatal(r.Interfaces)
	}
	r = buildRecord(&host{addr: netip.MustParseAddr("10.0.0.3"), method: "tcp", open: []int{9100}})
	if r.ExternalID != "ip:10.0.0.3" || r.Type != "printer" || r.Name != "10.0.0.3" {
		t.Fatalf("%+v", r)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		open   []int
		vendor string
		ttl    int
		typ    string
		os     string
	}{
		{[]int{135, 445, 3389}, "", 128, "server", "Windows"},
		{[]int{135, 445}, "", 127, "client", "Windows"},
		{[]int{8006, 22}, "", 64, "hypervisor", ""},
		{[]int{80}, "Espressif Inc.", 64, "iot", ""},
		{nil, "", 255, "other", ""},
	}
	for _, c := range cases {
		typ, os := classify(c.open, c.vendor, c.ttl)
		if typ != c.typ || os != c.os {
			t.Errorf("%v %q %d: got %s/%s", c.open, c.vendor, c.ttl, typ, os)
		}
	}
}

// TestScanLoopback runs a real scan against a local listener (TCP ping and
// connect scan; ICMP when the sandbox allows ping sockets).
func TestScanLoopback(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	src := protocol.Source{ID: "s", Kind: protocol.KindNetscan, Targets: []string{"127.0.0.1/32"},
		Options: map[string]string{"ports": strconv.Itoa(port), "rate": "1000", "timeout": "500"}}
	s, err := newScanner(src, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.lookupAddr = func(context.Context, string) ([]string, error) { return []string{"localhost."}, nil }
	s.neighbors = func() (map[netip.Addr]neighbor, string) { return map[netip.Addr]neighbor{}, "test" }
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tr, err := s.Test(ctx)
	if err != nil || !strings.Contains(tr.Message, "1 addresses") {
		t.Fatal(tr, err)
	}
	recs, err := s.Inventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].ExternalID != "ip:127.0.0.1" || recs[0].Attributes["open_ports"] != strconv.Itoa(port) || recs[0].Hostname != "localhost" {
		t.Fatalf("%+v", recs)
	}
	st, err := s.Status(ctx)
	if err != nil || len(st) != 1 || st[0].State != protocol.StateOK {
		t.Fatalf("%+v %v", st, err)
	}

	// Host goes away: the status must say so.
	s.mu.Lock()
	s.known = map[string]netip.Addr{"ip:192.0.2.1": netip.MustParseAddr("192.0.2.1")} // TEST-NET-1, never answers
	s.mu.Unlock()
	s.openICMP = func() (*icmpPinger, error) { return nil, errors.New("disabled") }
	s.timeout = 200 * time.Millisecond
	st, err = s.Status(ctx)
	if err != nil || len(st) != 1 || st[0].State != protocol.StateOff {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestNewRejectsBadOptions(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, o := range []map[string]string{{"rate": "0"}, {"concurrency": "99999"}, {"ports": "x"}, {"timeout": "1"}} {
		if _, err := New(protocol.Source{Targets: []string{"10.0.0.0/24"}, Options: o}, log); err == nil {
			t.Errorf("%v must be rejected", o)
		}
	}
}
