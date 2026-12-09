package netscan

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/netallow"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

func TestFactoryHonoursNetAllow(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	allow, _ := netallow.Parse("10.0.0.0/30")
	c, err := Factory(allow)(protocol.Source{Kind: protocol.KindNetscan, Targets: []string{"10.0.0.0/29"}}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range c.(*Scanner).addrs {
		if !allow.Contains(a) {
			t.Fatalf("%s outside NV_NET_ALLOW is scanned", a)
		}
	}
	if n := len(c.(*Scanner).addrs); n != 3 { // .1-.3 (.0 is the network address of the /29)
		t.Fatalf("got %d addresses", n)
	}
	if _, err := Factory(allow)(protocol.Source{Kind: protocol.KindNetscan, Targets: []string{"192.168.0.0/24"}}, quiet); !errors.Is(err, netallow.ErrDenied) {
		t.Fatalf("got %v", err)
	}
}
