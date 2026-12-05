// Package httpsrc runs the HTTP sources (Proxmox, vCenter, Checkmk, Wazuh,
// Rancher, Pi-hole) with the connectors of the shared netventory module, so
// the agent fetches them exactly like the server does.
package httpsrc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	// Registers every connector kind.
	_ "github.com/Horizon-Labs-hlabs/netventory/connector/all"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/httpallow"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

// urlOptions are options that hold further URLs the connector contacts.
var urlOptions = []string{"indexer_url"}

// Factory returns the collector factory for HTTP sources. allow (may be nil)
// is NV_HTTP_ALLOW.
func Factory(allow *httpallow.Allow) collector.Factory {
	return func(src protocol.Source, log *slog.Logger) (collector.Collector, error) {
		if !connector.Registered(src.Kind) {
			return nil, fmt.Errorf("unknown source kind %q", src.Kind)
		}
		if err := allow.CheckURL(src.BaseURL); err != nil {
			return nil, err
		}
		for _, k := range urlOptions {
			if err := allow.CheckURL(src.Options[k]); err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
		}
		cfg := connector.Config{BaseURL: src.BaseURL, VerifyTLS: src.VerifyTLS, CAPEM: src.CAPEM, Options: src.Options, Secret: src.Secret}
		if allow != nil {
			cfg.DialContext = allow.DialContext
		}
		if !src.VerifyTLS {
			log.Warn("TLS certificate verification is disabled for this source")
		}
		conn, err := connector.New(src.Kind, cfg)
		if err != nil {
			return nil, err
		}
		return &source{conn: conn}, nil
	}
}

type source struct{ conn connector.Connector }

func (s *source) Test(ctx context.Context) (*protocol.TestResult, error) { return s.conn.Test(ctx) }

func (s *source) Inventory(ctx context.Context) ([]protocol.Record, error) {
	recs, _, err := s.InventoryWithExtras(ctx)
	return recs, err
}

func (s *source) Status(ctx context.Context) ([]protocol.Status, error) { return s.conn.Status(ctx) }

// InventoryWithExtras also collects the DNS records (Pi-hole) and the
// vulnerabilities (Wazuh, Rancher) of the source, as the server does after
// an inventory: a DNS error fails the run, a vulnerability error is only
// reported, and "not configured" leaves the stored findings untouched.
func (s *source) InventoryWithExtras(ctx context.Context) ([]protocol.Record, collector.Extras, error) {
	var x collector.Extras
	recs, err := s.conn.Inventory(ctx)
	if err != nil {
		return recs, x, err
	}
	if ds, ok := s.conn.(connector.DNSSource); ok {
		list, err := ds.DNSRecords(ctx)
		if err != nil {
			return recs, x, fmt.Errorf("dns records: %w", err)
		}
		if list == nil {
			list = []protocol.DNSRecord{}
		}
		x.DNS = &list
	}
	if vs, ok := s.conn.(connector.VulnSource); ok {
		list, err := vs.Vulnerabilities(ctx)
		switch {
		case errors.Is(err, connector.ErrNotConfigured):
		case err != nil:
			x.VulnsError = err.Error()
		default:
			if list == nil {
				list = []protocol.Vuln{}
			}
			x.Vulns = &list
		}
	}
	return recs, x, nil
}
