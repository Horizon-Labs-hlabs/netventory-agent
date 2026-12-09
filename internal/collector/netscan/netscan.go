// Package netscan is a pure-Go network discovery collector (no nmap): ICMP
// echo (raw socket with CAP_NET_RAW, unprivileged ping socket otherwise,
// TCP-connect ping as last resort), TCP-connect port scan, MAC addresses
// from the kernel neighbor table, reverse DNS and IEEE OUI vendor lookup.
// It only scans the targets netventory configured for the source.
package netscan

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector/netscan/oui"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/netallow"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

// Version of the collector, reported by Test.
const Version = "netscan/1"

type Scanner struct {
	log     *slog.Logger
	addrs   []netip.Addr
	ports   []int
	rate    int
	workers int
	timeout time.Duration

	// replaceable for tests
	neighbors  func() (map[netip.Addr]neighbor, string)
	lookupAddr func(ctx context.Context, addr string) ([]string, error)
	openICMP   func() (*icmpPinger, error)

	mu    sync.Mutex
	known map[string]netip.Addr // external id -> last seen address
}

// New validates the source options and builds a scanner.
func New(src protocol.Source, log *slog.Logger) (collector.Collector, error) {
	return newScanner(src, log, nil)
}

// Factory returns a constructor that only scans addresses inside allow
// (NV_NET_ALLOW; nil means no limit).
func Factory(allow *netallow.Allow) collector.Factory {
	return func(src protocol.Source, log *slog.Logger) (collector.Collector, error) {
		return newScanner(src, log, allow)
	}
}

func newScanner(src protocol.Source, log *slog.Logger, allow *netallow.Allow) (*Scanner, error) {
	opts := src.Options
	if opts == nil {
		opts = map[string]string{}
	}
	addrs, err := expandTargets(src.Targets, opts["exclude"])
	if err != nil {
		return nil, err
	}
	addrs, dropped := allow.Filter(addrs)
	if len(addrs) == 0 {
		return nil, fmt.Errorf("all targets are %w", netallow.ErrDenied)
	}
	if dropped > 0 {
		log.Warn("targets outside NV_NET_ALLOW are skipped", "skipped", dropped, "scanned", len(addrs))
	}
	ports, err := parsePorts(opts["ports"])
	if err != nil {
		return nil, err
	}
	rate, err := parseIntOpt(opts, "rate", 300, 1, maxRate)
	if err != nil {
		return nil, err
	}
	workers, err := parseIntOpt(opts, "concurrency", 64, 1, maxWorkers)
	if err != nil {
		return nil, err
	}
	tmo, err := parseIntOpt(opts, "timeout", 1000, 100, 10000)
	if err != nil {
		return nil, err
	}
	r := net.Resolver{}
	return &Scanner{
		log: log, addrs: addrs, ports: ports, rate: rate, workers: workers,
		timeout:    time.Duration(tmo) * time.Millisecond,
		neighbors:  neighbors,
		lookupAddr: r.LookupAddr,
		openICMP:   openICMP,
		known:      map[string]netip.Addr{},
	}, nil
}

type host struct {
	addr   netip.Addr
	alive  bool
	method string // icmp | tcp | arp
	ttl    int
	open   []int
	names  []string
	neigh  *neighbor
}

func (s *Scanner) Test(ctx context.Context) (*protocol.TestResult, error) {
	res := &protocol.TestResult{Version: Version, Warnings: []string{}}
	mode := modeTCP
	if p, err := s.openICMP(); err == nil {
		mode = p.mode()
		p.Close()
	} else {
		res.Warnings = append(res.Warnings, "ICMP is not available (grant CAP_NET_RAW or allow ping sockets); falling back to TCP-connect ping, hosts without open or closed TCP ports may be missed")
	}
	_, nsrc := s.neighbors()
	if nsrc == "" {
		res.Warnings = append(res.Warnings, fmt.Sprintf("no neighbor table on %s: MAC addresses and vendors are unavailable", runtime.GOOS))
	} else {
		res.Warnings = append(res.Warnings, "MAC addresses are only visible for hosts in the agent's own layer-2 segments (run with network_mode: host)")
	}
	res.Message = fmt.Sprintf("%d addresses, %d ports per host, ping mode %s, rate %d/s, concurrency %d, neighbor source %s",
		len(s.addrs), len(s.ports), mode, s.rate, s.workers, orDash(nsrc))
	return res, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Inventory discovers live hosts, scans their ports and builds records.
func (s *Scanner) Inventory(ctx context.Context) ([]protocol.Record, error) {
	hosts, err := s.discover(ctx, s.addrs)
	if err != nil {
		return nil, err
	}
	s.portScan(ctx, hosts)
	s.resolve(ctx, hosts)
	s.attachNeighbors(hosts)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	recs := make([]protocol.Record, 0, len(hosts))
	known := map[string]netip.Addr{}
	seen := map[string]int{}
	for _, h := range hosts {
		r := buildRecord(h)
		if i, dup := seen[r.ExternalID]; dup {
			// Same MAC on several addresses (e.g. a router with aliases): merge.
			recs[i].IPs = append(recs[i].IPs, r.IPs...)
			if len(recs[i].Interfaces) > 0 {
				recs[i].Interfaces[0].IPs = append(recs[i].Interfaces[0].IPs, r.IPs...)
			}
			continue
		}
		seen[r.ExternalID] = len(recs)
		known[r.ExternalID] = h.addr
		recs = append(recs, r)
	}
	s.mu.Lock()
	s.known = known
	s.mu.Unlock()
	return recs, nil
}

// Status checks the hosts of the last inventory (or sweeps the targets when
// there was none yet) and reports up (ok) or down (off).
func (s *Scanner) Status(ctx context.Context) ([]protocol.Status, error) {
	s.mu.Lock()
	known := make(map[string]netip.Addr, len(s.known))
	for k, v := range s.known {
		known[k] = v
	}
	s.mu.Unlock()
	if len(known) == 0 {
		hosts, err := s.discover(ctx, s.addrs)
		if err != nil {
			return nil, err
		}
		s.attachNeighbors(hosts)
		out := make([]protocol.Status, 0, len(hosts))
		for _, h := range hosts {
			out = append(out, upStatus(externalID(h), h))
		}
		return out, nil
	}
	addrs := make([]netip.Addr, 0, len(known))
	for _, a := range known {
		addrs = append(addrs, a)
	}
	hosts, err := s.discover(ctx, addrs)
	if err != nil {
		return nil, err
	}
	up := map[netip.Addr]*host{}
	for _, h := range hosts {
		up[h.addr] = h
	}
	ids := make([]string, 0, len(known))
	for id := range known {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]protocol.Status, 0, len(ids))
	for _, id := range ids {
		a := known[id]
		if h, ok := up[a]; ok {
			out = append(out, upStatus(id, h))
		} else {
			out = append(out, protocol.Status{ExternalID: id, State: protocol.StateOff, Summary: "down: no answer from " + a.String(), Details: map[string]any{"ip": a.String()}})
		}
	}
	return out, nil
}

func upStatus(id string, h *host) protocol.Status {
	d := map[string]any{"ip": h.addr.String(), "method": h.method}
	if h.ttl > 0 {
		d["ttl"] = h.ttl
	}
	return protocol.Status{ExternalID: id, State: protocol.StateOK, Summary: "up (" + h.method + ")", Details: d}
}

// discover probes addrs and returns the live hosts, sorted by address.
func (s *Scanner) discover(ctx context.Context, addrs []netip.Addr) ([]*host, error) {
	pinger, err := s.openICMP()
	if err != nil {
		pinger = nil
		s.log.Debug("ICMP unavailable, using TCP-connect ping", "err", err)
	} else {
		defer pinger.Close()
	}
	lim := newLimiter(s.rate)
	var (
		mu    sync.Mutex
		found = map[netip.Addr]*host{}
	)
	s.parallel(ctx, len(addrs), func(i int) {
		a := addrs[i]
		if lim.Wait(ctx) != nil {
			return
		}
		h := s.probe(ctx, pinger, a)
		if h.alive {
			mu.Lock()
			found[a] = h
			mu.Unlock()
		}
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Hosts that drop ICMP and TCP still answer ARP on the local segment.
	nb, _ := s.neighbors()
	want := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		want[a] = struct{}{}
	}
	for a, n := range nb {
		if _, ok := want[a]; !ok || !n.Reachable {
			continue
		}
		if _, ok := found[a]; !ok {
			found[a] = &host{addr: a, alive: true, method: "arp"}
		}
	}
	out := make([]*host, 0, len(found))
	for _, h := range found {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].addr.Less(out[j].addr) })
	return out, nil
}

func (s *Scanner) probe(ctx context.Context, pinger *icmpPinger, a netip.Addr) *host {
	h := &host{addr: a}
	if pinger != nil && a.Is4() {
		for try := 0; try < 2 && ctx.Err() == nil; try++ {
			if ok, ttl := pinger.Ping(ctx, a, s.timeout); ok {
				h.alive, h.method, h.ttl = true, "icmp", ttl
				return h
			}
		}
	}
	if ok, open := tcpAlive(ctx, a, tcpPingPorts, s.timeout); ok {
		h.alive, h.method = true, "tcp"
		if open > 0 {
			h.open = append(h.open, open)
		}
	}
	return h
}

func (s *Scanner) portScan(ctx context.Context, hosts []*host) {
	if len(s.ports) == 0 || len(hosts) == 0 {
		return
	}
	type task struct {
		h    *host
		port int
	}
	tasks := make([]task, 0, len(hosts)*len(s.ports))
	for _, h := range hosts {
		for _, p := range s.ports {
			tasks = append(tasks, task{h, p})
		}
	}
	lim := newLimiter(s.rate)
	var mu sync.Mutex
	s.parallel(ctx, len(tasks), func(i int) {
		t := tasks[i]
		if lim.Wait(ctx) != nil {
			return
		}
		dctx, cancel := context.WithTimeout(ctx, s.timeout)
		open, _ := dialTCP(dctx, t.h.addr, t.port)
		cancel()
		if open {
			mu.Lock()
			t.h.open = append(t.h.open, t.port)
			mu.Unlock()
		}
	})
	for _, h := range hosts {
		h.open = uniqueSorted(h.open)
	}
}

func (s *Scanner) resolve(ctx context.Context, hosts []*host) {
	s.parallel(ctx, len(hosts), func(i int) {
		h := hosts[i]
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		names, err := s.lookupAddr(rctx, h.addr.String())
		if err != nil {
			return
		}
		for _, n := range names {
			n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
			if n != "" {
				h.names = append(h.names, n)
			}
		}
	})
}

func (s *Scanner) attachNeighbors(hosts []*host) {
	nb, _ := s.neighbors()
	for _, h := range hosts {
		if n, ok := nb[h.addr]; ok {
			h.neigh = &n
		}
	}
}

// parallel runs fn(0..n-1) on at most s.workers goroutines.
func (s *Scanner) parallel(ctx context.Context, n int, fn func(int)) {
	if n == 0 {
		return
	}
	idx := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < min(s.workers, n); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idx {
				fn(i)
			}
		}()
	}
loop:
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			break loop
		case idx <- i:
		}
	}
	close(idx)
	wg.Wait()
}

func uniqueSorted(in []int) []int {
	sort.Ints(in)
	out := in[:0]
	for i, v := range in {
		if i == 0 || v != in[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func externalID(h *host) string {
	if h.neigh != nil && len(h.neigh.MAC) > 0 {
		return strings.ToLower(h.neigh.MAC.String())
	}
	return "ip:" + h.addr.String()
}

// buildRecord maps one discovered host to a netventory record.
func buildRecord(h *host) protocol.Record {
	ip := h.addr.String()
	r := protocol.Record{
		ExternalID: externalID(h),
		Name:       ip,
		IPs:        []string{ip},
		Attributes: map[string]string{"discovery": h.method},
	}
	if len(h.names) > 0 {
		fqdn := h.names[0]
		r.Hostname, _, _ = strings.Cut(fqdn, ".")
		r.Name = r.Hostname
		if strings.Contains(fqdn, ".") {
			r.FQDN = fqdn
		}
		r.Attributes["rdns"] = strings.Join(h.names, ",")
	}
	var macVendor string
	if h.neigh != nil && len(h.neigh.MAC) > 0 {
		mac := strings.ToLower(h.neigh.MAC.String())
		r.Interfaces = []protocol.Interface{{Name: "lan", MAC: mac, IPs: []string{ip}}}
		r.Attributes["mac"] = mac
		if h.neigh.Iface != "" {
			r.Attributes["seen_on"] = h.neigh.Iface // the agent's interface that saw the host
		}
		if oui.IsLocal(h.neigh.MAC) {
			r.Attributes["mac_randomized"] = "true"
		} else if macVendor = oui.Vendor(h.neigh.MAC); macVendor != "" {
			r.Vendor = macVendor
			r.Attributes["mac_vendor"] = macVendor
		}
	}
	if len(h.open) > 0 {
		ps := make([]string, len(h.open))
		for i, p := range h.open {
			ps[i] = strconv.Itoa(p)
		}
		r.Attributes["open_ports"] = strings.Join(ps, ",")
	}
	if h.ttl > 0 {
		r.Attributes["ttl"] = strconv.Itoa(h.ttl)
		r.Attributes["os_hint"] = osHint(h.ttl)
	}
	r.Type, r.OS = classify(h.open, macVendor, h.ttl)
	return r
}
