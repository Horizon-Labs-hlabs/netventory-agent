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

// Factory builds a collector for a source. It must reject invalid options.
type Factory func(src protocol.Source, log *slog.Logger) (Collector, error)
