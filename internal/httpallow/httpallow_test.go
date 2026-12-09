package httpallow

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	if a, err := Parse("  "); a != nil || err != nil {
		t.Fatalf("empty: %v %v", a, err)
	}
	a, err := Parse("pve.example.lan, *.corp.lan;10.0.0.0/24 192.168.1.5 2001:db8::/48")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.String(), "10.0.0.0/24") || !strings.Contains(a.String(), "*.corp.lan") {
		t.Fatalf("string %s", a)
	}
	for _, bad := range []string{"*.lan", "*.", "10.0.0.0/33", "bad_host", "fe80::1%eth0", "-x.lan", "http://x"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCheckURL(t *testing.T) {
	names, _ := Parse("pve.example.lan,*.corp.lan")
	cidrs, _ := Parse("10.0.0.0/24")
	var none *Allow
	cases := []struct {
		a   *Allow
		url string
		ok  bool
	}{
		{none, "https://anything:8006", true},
		{names, "https://pve.example.lan:8006", true},
		{names, "https://PVE.example.lan.:8006", true},
		{names, "https://wazuh.corp.lan", true},
		{names, "https://corp.lan", false},
		{names, "https://evilcorp.lan", false},
		{names, "https://other.example.lan", false},
		{names, "https://10.0.0.5", false},
		{cidrs, "https://10.0.0.5:8006", true},
		{cidrs, "https://[::ffff:10.0.0.5]:8006", true},
		{cidrs, "https://10.0.1.5", false},
		{cidrs, "https://name.lan", true}, // checked on dial
	}
	for _, c := range cases {
		if err := c.a.CheckURL(c.url); (err == nil) != c.ok {
			t.Errorf("%s with %s: %v", c.url, c.a, err)
		}
	}
}

func TestDialContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	ctx := context.Background()

	in, _ := Parse("127.0.0.0/8")
	c, err := in.DialContext(ctx, "tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("allowed IP refused: %v", err)
	}
	_ = c.Close()
	// localhost resolves into the CIDR: allowed after resolution.
	if c, err = in.DialContext(ctx, "tcp", "localhost:"+port); err != nil {
		t.Fatalf("name resolving into the CIDR refused: %v", err)
	}
	_ = c.Close()

	out, _ := Parse("10.0.0.0/24")
	if _, err := out.DialContext(ctx, "tcp", "127.0.0.1:"+port); !errors.Is(err, ErrDenied) {
		t.Fatalf("IP outside allowed: %v", err)
	}
	if _, err := out.DialContext(ctx, "tcp", "localhost:"+port); !errors.Is(err, ErrDenied) {
		t.Fatalf("name resolving outside allowed: %v", err)
	} else if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "::1") {
		t.Fatalf("error reveals the resolved address (DNS oracle for the server): %v", err)
	}
	named, _ := Parse("localhost")
	if c, err = named.DialContext(ctx, "tcp", "localhost:"+port); err != nil {
		t.Fatalf("name entry refused: %v", err)
	}
	_ = c.Close()
}
