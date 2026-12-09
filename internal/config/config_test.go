package config

import (
	"log/slog"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

const tok = "nva_0123456789abcdef0123"

func TestLoad(t *testing.T) {
	c, err := Load(env(map[string]string{"NV_URL": "https://nv.example.com/", "NV_TOKEN": tok, "NV_LOG_LEVEL": "debug", "NV_NAME": "pi",
		"NV_HTTP_ALLOW": "*.lab.lan", "NV_NET_ALLOW": "10.0.0.0/16"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.URL.String() != "https://nv.example.com" || c.Name != "pi" || c.LogLevel != slog.LevelDebug || c.HealthFile != DefaultHealthFile || c.NetAllow == nil {
		t.Fatalf("unexpected %+v", c)
	}
	if len(c.Warnings()) != 0 {
		t.Fatal(c.Warnings())
	}
	if strings.Contains(c.String(), tok) {
		t.Fatal("token leaked in String()")
	}
}

func TestLoadErrors(t *testing.T) {
	cases := []map[string]string{
		{},
		{"NV_URL": "https://x"},
		{"NV_URL": "ftp://x", "NV_TOKEN": tok},
		{"NV_URL": "https://u:p@x", "NV_TOKEN": tok}, //nolint:gosec // test: URLs with credentials are rejected
		{"NV_URL": "https://x", "NV_TOKEN": "abc_0123456789abcdef0123"},
		{"NV_URL": "https://x", "NV_TOKEN": "nva_short"},
		{"NV_URL": "https://x", "NV_TOKEN": "nva_0123456789abcdef 0123"},
		{"NV_URL": "https://x", "NV_TOKEN": tok, "NV_INSECURE_TLS": "maybe"},
		{"NV_URL": "https://x", "NV_TOKEN": tok, "NV_LOG_LEVEL": "loud"},
		{"NV_URL": "https://x", "NV_TOKEN": tok, "NV_NET_ALLOW": "0.0.0.0/0"},
		{"NV_URL": "https://x", "NV_TOKEN": tok, "NV_NET_ALLOW": "switch.lan"},
		{"NV_URL": "https://x", "NV_TOKEN": tok, "NV_HTTP_ALLOW": "::/0"},
	}
	for i, m := range cases {
		if _, err := Load(env(m)); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestWarnings(t *testing.T) {
	c, err := Load(env(map[string]string{"NV_URL": "http://x", "NV_TOKEN": tok, "NV_INSECURE_TLS": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	// plain http, insecure TLS, no NV_HTTP_ALLOW, no NV_NET_ALLOW
	if len(c.Warnings()) != 4 {
		t.Fatal(c.Warnings())
	}
}
