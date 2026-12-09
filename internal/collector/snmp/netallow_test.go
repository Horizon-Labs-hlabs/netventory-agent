package snmp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/netallow"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

func TestFactoryHonoursNetAllow(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	allow, _ := netallow.Parse("10.0.0.0/24")
	src := protocol.Source{Kind: protocol.KindSNMP, Options: map[string]string{"hosts": "10.0.0.1, 10.9.9.9, localhost"},
		Secret: map[string]string{"community": "c"}}
	col, err := Factory(allow)(src, quiet)
	if err != nil {
		t.Fatal(err)
	}
	c := col.(*Collector)
	if len(c.hosts) != 2 || c.hosts[0] != "10.0.0.1" || c.hosts[1] != "localhost" {
		t.Fatalf("hosts: %v", c.hosts)
	}
	// A host name is resolved by the agent; localhost lies outside the list.
	if _, err := c.dial(context.Background(), "localhost"); err == nil {
		t.Fatal("localhost (127.0.0.1) must be refused")
	}
	src.Options["hosts"] = "192.168.1.1"
	if _, err := Factory(allow)(src, quiet); !errors.Is(err, netallow.ErrDenied) {
		t.Fatalf("got %v", err)
	}
}
