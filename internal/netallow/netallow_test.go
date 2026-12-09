package netallow

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestParse(t *testing.T) {
	a, err := Parse("10.0.0.0/16, 192.168.1.5; 2001:db8::/48 ::ffff:172.16.0.0/108")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"10.0.255.1": true, "10.1.0.1": false, "192.168.1.5": true, "192.168.1.6": false,
		"2001:db8::1": true, "2001:db9::1": false, "::ffff:10.0.0.1": true, "172.16.3.4": true,
	} {
		if got := a.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Contains(%s) = %v, want %v", addr, got, want)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "host.lan", "10.0.0.0/33", "fe80::1%eth0"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if a, err := Parse("  "); a != nil || err != nil {
		t.Errorf("empty: %v %v", a, err)
	}
}

func TestNilAllowsAll(t *testing.T) {
	var a *Allow
	if !a.Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("nil must allow")
	}
	if h, err := a.Resolve(context.Background(), "switch.lan"); err != nil || h != "switch.lan" {
		t.Fatalf("got %q %v", h, err)
	}
}

func TestFilterAndResolve(t *testing.T) {
	a, _ := Parse("10.0.0.0/24")
	in := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.1.1"), netip.MustParseAddr("10.0.0.2")}
	out, dropped := a.Filter(in)
	if len(out) != 2 || dropped != 1 {
		t.Fatalf("got %v, %d", out, dropped)
	}
	if _, err := a.Resolve(context.Background(), "10.9.9.9"); !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v", err)
	}
	if h, err := a.Resolve(context.Background(), "10.0.0.7"); err != nil || h != "10.0.0.7" {
		t.Fatalf("got %q %v", h, err)
	}
}
