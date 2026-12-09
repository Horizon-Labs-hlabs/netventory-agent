// Package snmp collects inventory and health from network devices over SNMP
// v2c/v3 (read-only GET/GETNEXT/GETBULK) with device profiles for switches,
// firewalls, Synology and QNAP NAS and user-defined OIDs.
package snmp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/netallow"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

// Version of the collector, reported by Test.
const Version = "snmp/1"

const (
	maxHosts    = 1024
	hostWorkers = 8
)

// Profiles.
const (
	profAuto     = "auto"
	profGeneric  = "generic"
	profSwitch   = "switch"
	profFirewall = "firewall"
	profSynology = "synology"
	profQNAP     = "qnap"
	profCustom   = "custom"
)

var validTypes = map[string]bool{"server": true, "vm": true, "client": true, "switch": true, "router": true, "firewall": true,
	"access_point": true, "storage": true, "printer": true, "iot": true, "cloud_resource": true, "hypervisor": true,
	"container": true, "phone": true, "other": true}

type Collector struct {
	log      *slog.Logger
	hosts    []string
	profile  string
	custom   []customOID
	typ      string
	vendor   string
	params   params
	warnings []string
	dial     func(ctx context.Context, host string) (session, error)

	mu    sync.Mutex
	known map[string]string // host -> external id of the last inventory
}

// New validates the options and secrets of an agent_snmp source.
func New(src protocol.Source, log *slog.Logger) (collector.Collector, error) {
	return newCollector(src, log)
}

// Factory returns a constructor that only queries hosts inside allow
// (NV_NET_ALLOW; nil means no limit). Host names are resolved by the agent
// and the session goes to the checked address.
func Factory(allow *netallow.Allow) collector.Factory {
	return func(src protocol.Source, log *slog.Logger) (collector.Collector, error) {
		c, err := newCollector(src, log)
		if err != nil || allow == nil {
			return c, err
		}
		kept := c.hosts[:0:0]
		for _, h := range c.hosts {
			if ip, err := netip.ParseAddr(h); err == nil && !allow.Contains(ip) {
				continue
			}
			kept = append(kept, h)
		}
		if len(kept) == 0 {
			return nil, fmt.Errorf("all hosts are %w", netallow.ErrDenied)
		}
		if n := len(c.hosts) - len(kept); n > 0 {
			log.Warn("hosts outside NV_NET_ALLOW are skipped", "skipped", n, "queried", len(kept))
		}
		c.hosts = kept
		dial := c.dial
		c.dial = func(ctx context.Context, host string) (session, error) {
			addr, err := allow.Resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			return dial(ctx, addr)
		}
		return c, nil
	}
}

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?$`)

func newCollector(src protocol.Source, log *slog.Logger) (*Collector, error) {
	opts, sec := src.Options, src.Secret
	if opts == nil {
		opts = map[string]string{}
	}
	if sec == nil {
		sec = map[string]string{}
	}
	c := &Collector{log: log, known: map[string]string{}}

	hosts, err := parseHosts(opts["hosts"], src.Targets)
	if err != nil {
		return nil, err
	}
	c.hosts = hosts

	c.profile = strings.ToLower(strings.TrimSpace(opts["profile"]))
	switch c.profile {
	case "":
		c.profile = profAuto
	case profAuto, profGeneric, profSwitch, profFirewall, profSynology, profQNAP, profCustom:
	default:
		return nil, fmt.Errorf("profile must be auto, switch, firewall, synology, qnap or custom")
	}
	if c.custom, err = parseCustomOIDs(opts["custom_oids"]); err != nil {
		return nil, err
	}
	if c.profile == profCustom && len(c.custom) == 0 {
		return nil, errors.New("profile custom needs custom_oids")
	}
	c.typ = strings.ToLower(strings.TrimSpace(opts["type"]))
	if c.typ != "" && !validTypes[c.typ] {
		return nil, fmt.Errorf("type %q is not a valid asset type", c.typ)
	}
	c.vendor = strings.TrimSpace(opts["vendor"])
	if len(c.vendor) > 100 {
		return nil, errors.New("vendor is too long")
	}

	if c.params, c.warnings, err = parseParams(opts, sec); err != nil {
		return nil, err
	}
	c.dial = func(ctx context.Context, host string) (session, error) { return dialGoSNMP(ctx, host, c.params) }
	return c, nil
}

func parseHosts(list string, targets []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(h string) error {
		h = strings.TrimSpace(h)
		if h == "" || seen[strings.ToLower(h)] {
			return nil
		}
		if a, err := netip.ParseAddr(h); err == nil {
			if a.IsUnspecified() || a.IsMulticast() {
				return fmt.Errorf("host %q is not a unicast address", h)
			}
			h = a.Unmap().String()
		} else if len(h) > 253 || !hostnameRE.MatchString(h) {
			return fmt.Errorf("host %q is neither an IP address nor a host name", h)
		}
		seen[strings.ToLower(h)] = true
		out = append(out, h)
		if len(out) > maxHosts {
			return fmt.Errorf("more than %d hosts", maxHosts)
		}
		return nil
	}
	for _, h := range protocol.SplitList(list) {
		if err := add(h); err != nil {
			return nil, err
		}
	}
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if !strings.Contains(t, "/") {
			if err := add(t); err != nil {
				return nil, err
			}
			continue
		}
		p, err := netip.ParsePrefix(t)
		if err != nil {
			return nil, fmt.Errorf("target %q: invalid CIDR", t)
		}
		p = p.Masked()
		if p.Addr().BitLen()-p.Bits() > 10 {
			return nil, fmt.Errorf("target %q: SNMP targets may be at most /22 (IPv4) or /118 (IPv6)", t)
		}
		hostBits := p.Addr().BitLen() - p.Bits()
		for a := p.Addr(); p.Contains(a); a = a.Next() {
			if hostBits >= 2 && (a == p.Addr() || (a.Is4() && !p.Contains(a.Next()))) {
				continue // network / broadcast
			}
			if err := add(a.String()); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("hosts: at least one host is required")
	}
	return out, nil
}

var authProtos = map[string]gosnmp.SnmpV3AuthProtocol{"md5": gosnmp.MD5, "sha": gosnmp.SHA, "sha1": gosnmp.SHA,
	"sha224": gosnmp.SHA224, "sha256": gosnmp.SHA256, "sha384": gosnmp.SHA384, "sha512": gosnmp.SHA512}

var privProtos = map[string]gosnmp.SnmpV3PrivProtocol{"des": gosnmp.DES, "aes": gosnmp.AES, "aes128": gosnmp.AES,
	"aes192": gosnmp.AES192, "aes256": gosnmp.AES256, "aes192c": gosnmp.AES192C, "aes256c": gosnmp.AES256C}

func parseParams(opts, sec map[string]string) (params, []string, error) {
	var w []string
	p := params{port: 161, timeout: 3 * time.Second, retries: 1}
	if v := strings.TrimSpace(opts["port"]); v != "" {
		n, err := parseInt(v, 1, 65535)
		if err != nil {
			return p, nil, errors.New("port must be between 1 and 65535")
		}
		p.port = uint16(n) //nolint:gosec // range checked
	}
	if v := strings.TrimSpace(opts["timeout"]); v != "" {
		n, err := parseInt(strings.TrimSuffix(v, "s"), 1, 60)
		if err != nil {
			return p, nil, errors.New("timeout must be 1-60 seconds")
		}
		p.timeout = time.Duration(n) * time.Second
	}
	if v := strings.TrimSpace(opts["retries"]); v != "" {
		n, err := parseInt(v, 0, 5)
		if err != nil {
			return p, nil, errors.New("retries must be 0-5")
		}
		p.retries = n
	}
	switch v := strings.ToLower(strings.TrimSpace(opts["version"])); v {
	case "", "2c", "v2c", "2":
		p.version = gosnmp.Version2c
		p.community = sec["community"]
		if p.community == "" {
			return p, nil, errors.New("secret community is required for SNMP v2c")
		}
		w = append(w, "SNMP v2c sends the community in clear text; prefer SNMPv3 with authPriv")
		if p.community == "public" {
			w = append(w, "the community is the default \"public\"")
		}
	case "3", "v3":
		p.version = gosnmp.Version3
		usm := &gosnmp.UsmSecurityParameters{UserName: sec["v3_user"]}
		if usm.UserName == "" {
			return p, nil, errors.New("secret v3_user is required for SNMPv3")
		}
		ap := strings.ToLower(strings.TrimSpace(sec["v3_auth_proto"]))
		pp := strings.ToLower(strings.TrimSpace(sec["v3_priv_proto"]))
		usm.AuthenticationPassphrase = sec["v3_auth_pass"]
		usm.PrivacyPassphrase = sec["v3_priv_pass"]
		p.msgFlags = gosnmp.NoAuthNoPriv
		usm.AuthenticationProtocol, usm.PrivacyProtocol = gosnmp.NoAuth, gosnmp.NoPriv
		if ap != "" && ap != "none" {
			a, ok := authProtos[ap]
			if !ok {
				return p, nil, errors.New("v3_auth_proto must be MD5, SHA, SHA224, SHA256, SHA384 or SHA512")
			}
			if len(usm.AuthenticationPassphrase) < 8 {
				return p, nil, errors.New("v3_auth_pass must have at least 8 characters")
			}
			usm.AuthenticationProtocol, p.msgFlags = a, gosnmp.AuthNoPriv
			if a == gosnmp.MD5 || a == gosnmp.SHA {
				w = append(w, "SNMPv3 auth protocol "+strings.ToUpper(ap)+" is weak; prefer SHA256 or SHA512")
			}
		}
		if pp != "" && pp != "none" {
			if p.msgFlags != gosnmp.AuthNoPriv {
				return p, nil, errors.New("SNMPv3 privacy requires an auth protocol")
			}
			pr, ok := privProtos[pp]
			if !ok {
				return p, nil, errors.New("v3_priv_proto must be DES, AES, AES192, AES256, AES192C or AES256C")
			}
			if len(usm.PrivacyPassphrase) < 8 {
				return p, nil, errors.New("v3_priv_pass must have at least 8 characters")
			}
			usm.PrivacyProtocol, p.msgFlags = pr, gosnmp.AuthPriv
			if pr == gosnmp.DES {
				w = append(w, "SNMPv3 privacy protocol DES is weak; prefer AES")
			}
		}
		if p.msgFlags != gosnmp.AuthPriv {
			w = append(w, "SNMPv3 without privacy: responses are not encrypted")
		}
		p.usm = usm
	default:
		return p, nil, errors.New("version must be 2c or 3")
	}
	return p, w, nil
}

func parseInt(s string, lo, hi int) (int, error) {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || fmt.Sprint(n) != s || n < lo || n > hi {
		return 0, errors.New("out of range")
	}
	return n, nil
}

// ---- collector interface ---------------------------------------------------

func (c *Collector) Test(ctx context.Context) (*protocol.TestResult, error) {
	res := &protocol.TestResult{Version: Version, Warnings: append([]string{}, c.warnings...)}
	type out struct {
		host, descr string
		err         error
	}
	n := min(len(c.hosts), 16)
	results := make([]out, n)
	c.parallel(ctx, c.hosts[:n], func(i int, h string) {
		s, err := c.dial(ctx, h)
		if err != nil {
			results[i] = out{host: h, err: err}
			return
		}
		defer func() { _ = s.Close() }()
		v, err := s.Get(oidSysDescr, oidSysName)
		if err == nil && len(v) == 0 {
			err = errors.New("no SYSTEM-MIB data")
		}
		results[i] = out{host: h, descr: str(v[oidSysName]) + " " + firstLine(str(v[oidSysDescr])), err: err}
	})
	ok := 0
	var first string
	for _, r := range results {
		if r.err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", r.host, r.err))
			continue
		}
		if ok == 0 {
			first = fmt.Sprintf("%s: %s", r.host, strings.TrimSpace(r.descr))
		}
		ok++
	}
	if len(c.hosts) > n {
		res.Warnings = append(res.Warnings, fmt.Sprintf("only the first %d of %d hosts were tested", n, len(c.hosts)))
	}
	if ok == 0 {
		res.Message = "no host answered"
		return res, fmt.Errorf("none of %d tested hosts answered SNMP (check address, port, version and credentials)", n)
	}
	res.Message = fmt.Sprintf("%d/%d hosts answered (profile %s); %s", ok, n, c.profile, first)
	return res, nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// Inventory polls every host and links LLDP neighbours between them.
func (c *Collector) Inventory(ctx context.Context) ([]protocol.Record, error) {
	devs := make([]*device, len(c.hosts))
	errs := make([]error, len(c.hosts))
	c.parallel(ctx, c.hosts, func(i int, h string) {
		devs[i], errs[i] = c.collect(ctx, h, true)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var ok []*device
	var failed []string
	known := map[string]string{}
	for i, d := range devs {
		if errs[i] != nil {
			c.log.Info("SNMP host failed", "host", c.hosts[i], "err", errs[i])
			failed = append(failed, fmt.Sprintf("%s: %v", c.hosts[i], errs[i]))
			continue
		}
		ok = append(ok, d)
		known[d.host] = d.rec.ExternalID
	}
	linkLLDP(ok)
	recs := make([]protocol.Record, 0, len(ok))
	seen := map[string]bool{}
	for _, d := range ok {
		if seen[d.rec.ExternalID] {
			continue // same device reached via two addresses
		}
		seen[d.rec.ExternalID] = true
		recs = append(recs, d.rec)
	}
	c.mu.Lock()
	for h, id := range known {
		c.known[h] = id
	}
	c.mu.Unlock()
	if len(ok) == 0 && len(failed) > 0 {
		return nil, fmt.Errorf("no host answered: %s", strings.Join(capList(failed, 5), "; "))
	}
	if len(failed) > 0 {
		return recs, fmt.Errorf("%d of %d hosts failed: %s", len(failed), len(c.hosts), strings.Join(capList(failed, 5), "; "))
	}
	return recs, nil
}

func capList(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return append(s[:n:n], fmt.Sprintf("… %d more", len(s)-n))
}

// Status polls the health-relevant objects of every host. Unreachable hosts
// of the last inventory are critical.
func (c *Collector) Status(ctx context.Context) ([]protocol.Status, error) {
	out := make([]*protocol.Status, len(c.hosts))
	c.parallel(ctx, c.hosts, func(i int, h string) {
		c.mu.Lock()
		id, known := c.known[h]
		c.mu.Unlock()
		d, err := c.collect(ctx, h, !known)
		if err != nil {
			if known {
				out[i] = &protocol.Status{ExternalID: id, State: protocol.StateCrit, Summary: "SNMP not reachable: " + err.Error(), Details: map[string]any{"host": h}}
			}
			return
		}
		if !known {
			c.mu.Lock()
			c.known[h] = d.rec.ExternalID
			c.mu.Unlock()
		} else {
			d.rec.ExternalID = id
		}
		st := d.status()
		out[i] = &st
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	res := make([]protocol.Status, 0, len(out))
	seen := map[string]bool{}
	for _, s := range out {
		if s != nil && !seen[s.ExternalID] {
			seen[s.ExternalID] = true
			res = append(res, *s)
		}
	}
	return res, nil
}

func (c *Collector) parallel(ctx context.Context, hosts []string, fn func(int, string)) {
	sem := make(chan struct{}, hostWorkers)
	var wg sync.WaitGroup
	for i, h := range hosts {
		select {
		case <-ctx.Done():
		case sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				defer func() {
					if p := recover(); p != nil {
						c.log.Error("SNMP collector panic", "host", h, "panic", fmt.Sprint(p))
					}
				}()
				fn(i, h)
			}()
			continue
		}
		break
	}
	wg.Wait()
}

// ---- device ----------------------------------------------------------------

type lldpNeighbor struct {
	localPort, chassisID, sysName, portID string
}

// device is the result of polling one host.
type device struct {
	host     string
	profile  string
	rec      protocol.Record
	sysName  string
	uptime   int64 // timeticks
	ifaceMAC []string
	lldp     []lldpNeighbor
	warn     []string
	crit     []string
	details  map[string]any
}

func (d *device) warnf(f string, a ...any) { d.warn = append(d.warn, fmt.Sprintf(f, a...)) }
func (d *device) critf(f string, a ...any) { d.crit = append(d.crit, fmt.Sprintf(f, a...)) }

func (d *device) status() protocol.Status {
	st := protocol.Status{ExternalID: d.rec.ExternalID, State: protocol.StateOK, Details: d.details}
	if st.Details == nil {
		st.Details = map[string]any{}
	}
	st.Details["host"] = d.host
	st.Details["profile"] = d.profile
	if d.uptime > 0 {
		st.Details["uptime_seconds"] = d.uptime / 100
		st.Details["uptime"] = formatUptime(d.uptime)
	}
	switch {
	case len(d.crit) > 0:
		st.State = protocol.StateCrit
		st.Summary = strings.Join(capList(append(d.crit, d.warn...), 3), "; ")
	case len(d.warn) > 0:
		st.State = protocol.StateWarn
		st.Summary = strings.Join(capList(d.warn, 3), "; ")
	default:
		st.Summary = "ok"
		if d.uptime > 0 {
			st.Summary = "ok, up " + formatUptime(d.uptime)
		}
	}
	if len(d.crit) > 0 {
		st.Details["critical"] = d.crit
	}
	if len(d.warn) > 0 {
		st.Details["warnings"] = d.warn
	}
	return st
}

// collect polls one host. full=false skips the objects only inventory needs.
func (c *Collector) collect(ctx context.Context, host string, full bool) (*device, error) {
	s, err := c.dial(ctx, host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	sys, err := s.Get(oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysContact, oidSysName, oidSysLocation)
	if err != nil {
		return nil, err
	}
	if len(sys) == 0 {
		return nil, errors.New("no SYSTEM-MIB data")
	}
	d := &device{host: host, details: map[string]any{}}
	descr := str(sys[oidSysDescr])
	objID := norm(str(sys[oidSysObjectID]))
	d.sysName = str(sys[oidSysName])
	d.uptime, _ = num(sys[oidSysUpTime])
	ent := enterprise(objID)

	d.rec = protocol.Record{Type: "other", Name: d.sysName, Attributes: map[string]string{}}
	if d.rec.Name == "" {
		d.rec.Name = host
	}
	if d.sysName != "" {
		d.rec.Hostname, _, _ = strings.Cut(d.sysName, ".")
		if strings.Contains(d.sysName, ".") {
			d.rec.FQDN = strings.ToLower(d.sysName)
		}
	}
	setAttr(d.rec.Attributes, "sys_descr", truncate(descr, 500))
	setAttr(d.rec.Attributes, "sys_object_id", objID)
	setAttr(d.rec.Attributes, "sys_location", str(sys[oidSysLocation]))
	setAttr(d.rec.Attributes, "sys_contact", str(sys[oidSysContact]))
	if d.uptime > 0 {
		d.rec.Attributes["uptime"] = formatUptime(d.uptime)
	}
	d.rec.Vendor = vendorName(ent)
	d.rec.Type, d.rec.OS = guessGeneric(descr)

	d.profile = c.profile
	if d.profile == profAuto {
		d.profile = detectProfile(s, ent, descr)
	}
	d.rec.Attributes["snmp_profile"] = d.profile

	ifs, err := collectInterfaces(s, d, full)
	if err != nil {
		c.log.Debug("IF-MIB failed", "host", host, "err", err)
	}
	if full {
		if err := collectIPs(s, d, ifs); err != nil {
			c.log.Debug("IP-MIB failed", "host", host, "err", err)
		}
		if err := collectEntity(s, d); err != nil {
			c.log.Debug("ENTITY-MIB failed", "host", host, "err", err)
		}
		if err := collectLLDP(s, d, ifs); err != nil {
			c.log.Debug("LLDP-MIB failed", "host", host, "err", err)
		}
	}

	var perr error
	switch d.profile {
	case profSwitch:
		perr = profileSwitch(s, d, ifs)
	case profFirewall:
		perr = profileFirewall(s, d, ent, descr)
	case profSynology:
		perr = profileSynology(s, d)
	case profQNAP:
		perr = profileQNAP(s, d)
	}
	if perr != nil {
		d.warnf("%s profile incomplete: %v", d.profile, perr)
	}
	if full && len(c.custom) > 0 {
		collectCustom(s, d, c.custom)
	}
	if c.profile == profCustom && c.typ == "" {
		d.rec.Type = "other"
	}
	if c.typ != "" {
		d.rec.Type = c.typ
	}
	if c.vendor != "" {
		d.rec.Vendor = c.vendor
	}

	if a, err := netip.ParseAddr(host); err == nil && !containsStr(d.rec.IPs, a.String()) {
		d.rec.IPs = append([]string{a.String()}, d.rec.IPs...)
	}
	d.rec.ExternalID = externalID(d)
	if len(d.rec.Attributes) == 0 {
		d.rec.Attributes = nil
	}
	return d, nil
}

// externalID: serial number when known, else sysName@host, else snmp:host.
func externalID(d *device) string {
	if s := strings.TrimSpace(d.rec.Serial); s != "" {
		return s
	}
	if d.sysName != "" {
		return strings.ToLower(d.sysName + "@" + d.host)
	}
	return "snmp:" + strings.ToLower(d.host)
}

// linkLLDP turns LLDP neighbours that are themselves devices of this source
// into connected_to relations.
func linkLLDP(devs []*device) {
	byMAC := map[string]string{}
	byName := map[string]string{}
	for _, d := range devs {
		for _, m := range d.ifaceMAC {
			if _, dup := byMAC[m]; !dup {
				byMAC[m] = d.rec.ExternalID
			}
		}
		if d.sysName != "" {
			byName[strings.ToLower(d.sysName)] = d.rec.ExternalID
			short, _, _ := strings.Cut(strings.ToLower(d.sysName), ".")
			if _, dup := byName[short]; !dup {
				byName[short] = d.rec.ExternalID
			}
		}
	}
	for _, d := range devs {
		targets := map[string]bool{}
		for _, n := range d.lldp {
			id := byMAC[strings.ToLower(n.chassisID)]
			if id == "" && n.sysName != "" {
				id = byName[strings.ToLower(n.sysName)]
				if id == "" {
					short, _, _ := strings.Cut(strings.ToLower(n.sysName), ".")
					id = byName[short]
				}
			}
			if id != "" && id != d.rec.ExternalID {
				targets[id] = true
			}
		}
		ids := make([]string, 0, len(targets))
		for id := range targets {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			d.rec.Relations = append(d.rec.Relations, protocol.RelationRef{Type: "connected_to", TargetExternalID: id})
		}
	}
}

func setAttr(m map[string]string, k, v string) {
	if v = strings.TrimSpace(v); v != "" {
		m[k] = v
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
