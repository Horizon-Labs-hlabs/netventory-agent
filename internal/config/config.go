// Package config reads the agent configuration from the environment. The
// agent only needs NV_URL and NV_TOKEN; everything else comes from netventory.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/httpallow"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/netallow"
)

// TokenPrefix is the prefix of every agent token.
const TokenPrefix = "nva_"

type Config struct {
	URL         *url.URL
	Token       string
	CAFile      string
	InsecureTLS bool
	LogLevel    slog.Level
	Name        string
	// HealthFile is where the run loop records its last successful poll.
	HealthFile string
	// HTTPAllow (NV_HTTP_ALLOW) limits the systems HTTP sources may contact;
	// nil means no limit.
	HTTPAllow *httpallow.Allow
	// NetAllow (NV_NET_ALLOW) limits the networks netscan and SNMP sources
	// may reach; nil means no limit.
	NetAllow *netallow.Allow
}

// String never includes the token.
func (c Config) String() string {
	return fmt.Sprintf("url=%s name=%s ca_file=%q insecure_tls=%t log_level=%s http_allow=%s net_allow=%s", c.URL, c.Name, c.CAFile, c.InsecureTLS, c.LogLevel, c.HTTPAllow, c.NetAllow)
}

// DefaultHealthFile is used when NV_HEALTH_FILE is not set.
const DefaultHealthFile = "/tmp/netventory-agent.health"

// Load reads the configuration through getenv (os.Getenv in production).
func Load(getenv func(string) string) (Config, error) {
	var c Config
	raw := strings.TrimSpace(getenv("NV_URL"))
	if raw == "" {
		return c, errors.New("NV_URL is required")
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("NV_URL must be http(s)://host[:port][/path] without credentials, query or fragment")
	}
	c.URL = u

	c.Token = strings.TrimSpace(getenv("NV_TOKEN"))
	if c.Token == "" {
		return c, errors.New("NV_TOKEN is required")
	}
	if !strings.HasPrefix(c.Token, TokenPrefix) || len(c.Token) < len(TokenPrefix)+16 {
		return c, fmt.Errorf("NV_TOKEN must start with %q and be at least %d characters", TokenPrefix, len(TokenPrefix)+16)
	}
	for _, r := range c.Token {
		if r <= ' ' || r > '~' {
			return c, errors.New("NV_TOKEN contains invalid characters")
		}
	}

	c.CAFile = strings.TrimSpace(getenv("NV_CA_FILE"))
	if v := strings.TrimSpace(getenv("NV_INSECURE_TLS")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("NV_INSECURE_TLS: %w", err)
		}
		c.InsecureTLS = b
	}

	switch strings.ToLower(strings.TrimSpace(getenv("NV_LOG_LEVEL"))) {
	case "", "info":
		c.LogLevel = slog.LevelInfo
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "warn", "warning":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		return c, errors.New("NV_LOG_LEVEL must be debug, info, warn or error")
	}

	c.Name = strings.TrimSpace(getenv("NV_NAME"))
	if c.Name == "" {
		h, _ := os.Hostname()
		c.Name = h
	}
	if len(c.Name) > 200 {
		c.Name = c.Name[:200]
	}
	c.HealthFile = strings.TrimSpace(getenv("NV_HEALTH_FILE"))
	if c.HealthFile == "" {
		c.HealthFile = DefaultHealthFile
	}
	allow, err := httpallow.Parse(getenv("NV_HTTP_ALLOW"))
	if err != nil {
		return c, fmt.Errorf("NV_HTTP_ALLOW: %w", err)
	}
	c.HTTPAllow = allow
	netAllow, err := netallow.Parse(getenv("NV_NET_ALLOW"))
	if err != nil {
		return c, fmt.Errorf("NV_NET_ALLOW: %w", err)
	}
	c.NetAllow = netAllow
	return c, nil
}

// Warnings returns configuration choices an operator should know about.
func (c Config) Warnings() []string {
	var w []string
	if c.URL != nil && c.URL.Scheme == "http" {
		w = append(w, "NV_URL uses plain http: the token and all credentials travel unencrypted; use https")
	}
	if c.InsecureTLS {
		w = append(w, "NV_INSECURE_TLS is set: the server certificate is NOT verified; use NV_CA_FILE instead")
	}
	// Without the local lists the server alone decides what the agent
	// reaches: a compromised server could use it against any system in this
	// network. Set them to the networks and systems you mean to collect.
	if c.HTTPAllow == nil {
		w = append(w, "NV_HTTP_ALLOW is not set: HTTP sources may contact any system this agent can reach; set it to the systems you collect from")
	}
	if c.NetAllow == nil {
		w = append(w, "NV_NET_ALLOW is not set: network scans and SNMP may target any network this agent can reach; set it to the networks you scan")
	}
	return w
}
