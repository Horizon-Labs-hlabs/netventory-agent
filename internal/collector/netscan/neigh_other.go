//go:build !linux

package netscan

import "net/netip"

// neighbors is only implemented on Linux (the agent's target platform).
func neighbors() (map[netip.Addr]neighbor, string) { return map[netip.Addr]neighbor{}, "" }
