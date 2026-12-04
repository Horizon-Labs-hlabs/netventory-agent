package oui

import (
	"net"
	"strings"
	"testing"
)

func TestVendor(t *testing.T) {
	if Len() < 10000 {
		t.Fatalf("table too small: %d", Len())
	}
	mac, _ := net.ParseMAC("00:11:32:aa:bb:cc") // Synology
	if v := Vendor(mac); !strings.Contains(strings.ToLower(v), "synology") {
		t.Fatalf("got %q", v)
	}
	local, _ := net.ParseMAC("da:a1:19:00:00:01")
	if !IsLocal(local) || Vendor(local) != "" {
		t.Fatal("locally administered MAC must have no vendor")
	}
}
