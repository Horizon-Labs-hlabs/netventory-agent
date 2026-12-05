// Package collector defines the contract every data-source implementation of
// the agent fulfils. Collectors only read from the network; they never change
// remote systems.
package collector

import (
	"context"
	"log/slog"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

// Collector gathers inventory and status for one configured source.
// Implementations must be safe for concurrent use.
type Collector interface {
	// Test validates the configuration and reachability without a full run.
	Test(ctx context.Context) (*protocol.TestResult, error)
	// Inventory returns all records the source currently sees.
	Inventory(ctx context.Context) ([]protocol.Record, error)
	// Status returns the current health of the records.
	Status(ctx context.Context) ([]protocol.Status, error)
}

// Extras are the DNS records and vulnerabilities an HTTP source provides
// besides its inventory; nil means the source provides none.
type Extras struct {
	DNS        *[]protocol.DNSRecord
	Vulns      *[]protocol.Vuln
	VulnsError string
}

// ExtrasCollector is implemented by collectors whose inventory upload also
// carries Extras.
type ExtrasCollector interface {
	InventoryWithExtras(ctx context.Context) ([]protocol.Record, Extras, error)
}

// Factory builds a collector for a source. It must reject invalid options.
type Factory func(src protocol.Source, log *slog.Logger) (Collector, error)
