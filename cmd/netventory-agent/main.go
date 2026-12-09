// netventory-agent collects inventory and status data inside networks that
// netventory cannot reach directly and pushes it to netventory over HTTPS.
// It only needs NV_URL and NV_TOKEN; everything else is configured centrally.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/client"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector/httpsrc"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector/netscan"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector/snmp"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/config"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/health"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/runner"
)

var version = "dev"

func main() {
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "run":
		os.Exit(run())
	case "healthcheck":
		os.Exit(healthcheck())
	case "version", "--version", "-v":
		fmt.Printf("netventory-agent %s (%s, %s/%s, protocol %d)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH, protocol.Version)
	case "help", "--help", "-h":
		usage(os.Stdout)
	default:
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(f *os.File) {
	_, _ = fmt.Fprintln(f, `usage: netventory-agent [run|healthcheck|version]

Environment:
  NV_URL           netventory base URL, e.g. https://netventory.example.com (required)
  NV_TOKEN         agent token (nva_...) created in netventory (required)
  NV_CA_FILE       PEM file with a CA certificate for a private netventory CA
  NV_INSECURE_TLS  true disables certificate verification (not recommended)
  NV_LOG_LEVEL     debug | info | warn | error (default info)
  NV_NAME          agent name shown in netventory (default: hostname)
  NV_HEALTH_FILE   health file path (default /tmp/netventory-agent.health)
  NV_HTTP_ALLOW    optional limit for HTTP sources: host names, *.domain, IPs,
                   CIDRs, comma-separated (default: no limit)`)
}

func healthcheck() int {
	path := os.Getenv("NV_HEALTH_FILE")
	if path == "" {
		path = config.DefaultHealthFile
	}
	if err := health.Check(path, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		return 1
	}
	return 0
}

func run() int {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	log.Info("starting netventory-agent", "version", version, "go", runtime.Version(), "arch", runtime.GOARCH, "url", cfg.URL.String(), "name", cfg.Name,
		"http_allow", cfg.HTTPAllow.String(), "net_allow", cfg.NetAllow.String())
	for _, w := range cfg.Warnings() {
		log.Warn(w)
	}
	api, err := client.New(cfg, version)
	if err != nil {
		log.Error("cannot create API client", "err", err)
		return 2
	}
	hostname, _ := os.Hostname()
	reg := protocol.RegisterRequest{
		Name:         cfg.Name,
		Hostname:     hostname,
		Version:      version,
		Arch:         runtime.GOARCH,
		OS:           runtime.GOOS,
		IPs:          localIPs(),
		Protocol:     protocol.Version,
		Capabilities: protocol.Capabilities,
	}
	factories := map[string]collector.Factory{
		protocol.KindNetscan: netscan.Factory(cfg.NetAllow),
		protocol.KindSNMP:    snmp.Factory(cfg.NetAllow),
	}
	httpSources := httpsrc.Factory(cfg.HTTPAllow)
	for _, k := range protocol.HTTPKinds {
		factories[k] = httpSources
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	r := runner.New(api, log, factories, reg, runner.Options{HealthFile: cfg.HealthFile})
	if err := r.Run(ctx); err != nil {
		log.Error("agent stopped with error", "err", err)
		return 1
	}
	return 0
}

// localIPs lists the agent's own global unicast addresses (for display only).
func localIPs() []string {
	out := []string{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || !n.IP.IsGlobalUnicast() {
			continue
		}
		out = append(out, n.IP.String())
	}
	return out
}
