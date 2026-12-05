package httpsrc

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/Horizon-Labs-hlabs/netventory/connector"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/httpallow"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

// fake is a connector with DNS records and vulnerabilities.
type fake struct {
	cfg     connector.Config
	vulnErr error
}

func (f *fake) Test(context.Context) (*connector.TestResult, error) {
	return &connector.TestResult{Version: "1", Message: "ok"}, nil
}

func (f *fake) Inventory(context.Context) ([]connector.Record, error) {
	return []connector.Record{{ExternalID: "vm-1", Type: "vm", Name: "vm-1"}}, nil
}

func (f *fake) Status(context.Context) ([]connector.Status, error) { return nil, nil }

func (f *fake) DNSRecords(context.Context) ([]connector.DNSRecord, error) {
	return []connector.DNSRecord{{Name: "nas.lan", Type: "A", Value: "10.0.0.5"}}, nil
}

func (f *fake) Vulnerabilities(context.Context) ([]connector.Vuln, error) {
	if f.vulnErr != nil {
		return nil, f.vulnErr
	}
	return []connector.Vuln{{ExternalID: "vm-1", CVE: "CVE-2024-1", Severity: "high"}}, nil
}

var last *fake

func init() {
	connector.Register("fake-test", func(cfg connector.Config) (connector.Connector, error) {
		last = &fake{cfg: cfg}
		return last, nil
	})
}

var log = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestExtras(t *testing.T) {
	c, err := Factory(nil)(protocol.Source{Kind: "fake-test", BaseURL: "https://pve.lan", VerifyTLS: true}, log)
	if err != nil {
		t.Fatal(err)
	}
	ec := c.(collector.ExtrasCollector)
	recs, x, err := ec.InventoryWithExtras(t.Context())
	if err != nil || len(recs) != 1 || x.DNS == nil || len(*x.DNS) != 1 || x.Vulns == nil || len(*x.Vulns) != 1 || x.VulnsError != "" {
		t.Fatalf("recs %v extras %+v err %v", recs, x, err)
	}
	last.vulnErr = connector.ErrNotConfigured
	if _, x, _ = ec.InventoryWithExtras(t.Context()); x.Vulns != nil || x.VulnsError != "" {
		t.Fatalf("not configured must keep stored findings: %+v", x)
	}
	last.vulnErr = errors.New("indexer down")
	if _, x, err = ec.InventoryWithExtras(t.Context()); err != nil || x.Vulns != nil || x.VulnsError != "indexer down" {
		t.Fatalf("vulnerability error must not fail the inventory: %+v %v", x, err)
	}
	if last.cfg.DialContext != nil {
		t.Fatal("dial hook set without NV_HTTP_ALLOW")
	}
}

func TestAllow(t *testing.T) {
	allow, _ := httpallow.Parse("10.0.0.0/24,*.corp.lan")
	f := Factory(allow)
	if _, err := f(protocol.Source{Kind: "fake-test", BaseURL: "https://10.0.0.5:8006"}, log); err != nil || last.cfg.DialContext == nil {
		t.Fatalf("allowed source: %v (dial hook set: %v)", err, last.cfg.DialContext != nil)
	}
	if _, err := f(protocol.Source{Kind: "fake-test", BaseURL: "https://10.0.1.5"}, log); !errors.Is(err, httpallow.ErrDenied) {
		t.Fatalf("source outside NV_HTTP_ALLOW: %v", err)
	}
	if _, err := f(protocol.Source{Kind: "fake-test", BaseURL: "https://wazuh.corp.lan", Options: map[string]string{"indexer_url": "https://192.168.1.9:9200"}}, log); !errors.Is(err, httpallow.ErrDenied) {
		t.Fatalf("indexer outside NV_HTTP_ALLOW: %v", err)
	}
	if _, err := f(protocol.Source{Kind: "no-such-kind", BaseURL: "https://10.0.0.5"}, log); err == nil {
		t.Fatal("unknown kind accepted")
	}
}

func TestRealKindsRegistered(t *testing.T) {
	for _, k := range protocol.HTTPKinds {
		if !connector.Registered(k) {
			t.Errorf("%s is not registered", k)
		}
	}
}
