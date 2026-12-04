package snmp

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
)

// session is the small SNMP surface the profiles use. Tests replace it with
// a fixture-backed mock; production uses gosnmp.
type session interface {
	// Get returns the values of oids; missing objects are omitted.
	Get(oids ...string) (map[string]gosnmp.SnmpPDU, error)
	// Walk returns all objects below root, keyed by normalised OID.
	Walk(root string) ([]gosnmp.SnmpPDU, error)
	Close() error
}

// maxWalk bounds the objects one walk may return (memory safety against
// devices with huge tables).
const maxWalk = 50000

var errWalkLimit = errors.New("walk result too large")

type params struct {
	port      uint16
	version   gosnmp.SnmpVersion
	community string
	msgFlags  gosnmp.SnmpV3MsgFlags
	usm       *gosnmp.UsmSecurityParameters
	timeout   time.Duration
	retries   int
}

type gosnmpSession struct{ g *gosnmp.GoSNMP }

func dialGoSNMP(ctx context.Context, host string, p params) (session, error) {
	g := &gosnmp.GoSNMP{
		Target:         host,
		Port:           p.port,
		Transport:      "udp",
		Context:        ctx,
		Timeout:        p.timeout,
		Retries:        p.retries,
		MaxOids:        30,
		MaxRepetitions: 20,
		Version:        p.version,
		Community:      p.community,
	}
	if p.version == gosnmp.Version3 {
		g.SecurityModel = gosnmp.UserSecurityModel
		g.MsgFlags = p.msgFlags
		// fresh parameters per session: gosnmp stores engine state in them
		g.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 p.usm.UserName,
			AuthenticationProtocol:   p.usm.AuthenticationProtocol,
			AuthenticationPassphrase: p.usm.AuthenticationPassphrase,
			PrivacyProtocol:          p.usm.PrivacyProtocol,
			PrivacyPassphrase:        p.usm.PrivacyPassphrase,
		}
	}
	if err := g.Connect(); err != nil {
		return nil, err
	}
	return &gosnmpSession{g: g}, nil
}

func (s *gosnmpSession) Close() error {
	if s.g.Conn != nil {
		return s.g.Conn.Close()
	}
	return nil
}

func (s *gosnmpSession) Get(oids ...string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	for i := 0; i < len(oids); i += s.g.MaxOids {
		chunk := oids[i:min(i+s.g.MaxOids, len(oids))]
		pkt, err := s.g.Get(chunk)
		if err != nil {
			return nil, err
		}
		if pkt.Error != gosnmp.NoError && pkt.Error != gosnmp.NoSuchName {
			return nil, fmt.Errorf("SNMP error %s", pkt.Error)
		}
		for _, v := range pkt.Variables {
			if present(v) {
				out[norm(v.Name)] = v
			}
		}
	}
	return out, nil
}

func (s *gosnmpSession) Walk(root string) ([]gosnmp.SnmpPDU, error) {
	var out []gosnmp.SnmpPDU
	fn := func(v gosnmp.SnmpPDU) error {
		if len(out) >= maxWalk {
			return errWalkLimit
		}
		if present(v) {
			v.Name = norm(v.Name)
			out = append(out, v)
		}
		return nil
	}
	var err error
	if s.g.Version == gosnmp.Version1 {
		err = s.g.Walk(root, fn)
	} else {
		err = s.g.BulkWalk(root, fn)
	}
	return out, err
}

func present(v gosnmp.SnmpPDU) bool {
	switch v.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
		return false
	}
	return true
}

func norm(oid string) string { return strings.TrimPrefix(oid, ".") }

// ---- value helpers ---------------------------------------------------------

// str renders a value as text: printable octet strings as-is, binary ones as
// colon-separated hex.
func str(v gosnmp.SnmpPDU) string {
	switch val := v.Value.(type) {
	case []byte:
		return bytesToString(val)
	case string:
		return strings.TrimSpace(val)
	case nil:
		return ""
	default:
		if n := gosnmp.ToBigInt(val); n != nil {
			return n.String()
		}
		return strings.TrimSpace(fmt.Sprint(val))
	}
}

func bytesToString(b []byte) string {
	t := strings.TrimRight(string(b), "\x00")
	if utf8.ValidString(t) {
		printable := true
		for _, r := range t {
			if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
				printable = false
				break
			}
		}
		if printable {
			return strings.TrimSpace(t)
		}
	}
	return hexColon(b)
}

func hexColon(b []byte) string {
	h := hex.EncodeToString(b)
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}

// num returns an integer value.
func num(v gosnmp.SnmpPDU) (int64, bool) {
	switch v.Type {
	case gosnmp.OctetString:
		n, err := strconv.ParseInt(strings.TrimSpace(str(v)), 10, 64)
		return n, err == nil
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Counter64, gosnmp.Uinteger32:
		n := gosnmp.ToBigInt(v.Value)
		if n == nil || !n.IsInt64() {
			return 0, false
		}
		return n.Int64(), true
	}
	return 0, false
}

// mac renders a 6-byte value as a lowercase MAC address.
func mac(v gosnmp.SnmpPDU) string {
	b, ok := v.Value.([]byte)
	if !ok || len(b) != 6 {
		return ""
	}
	zero := true
	for _, x := range b {
		if x != 0 {
			zero = false
		}
	}
	if zero {
		return ""
	}
	return net.HardwareAddr(b).String()
}

// column returns the values of one table column keyed by row index.
func column(rows []gosnmp.SnmpPDU, col string) map[string]gosnmp.SnmpPDU {
	prefix := norm(col) + "."
	out := map[string]gosnmp.SnmpPDU{}
	for _, v := range rows {
		if idx, ok := strings.CutPrefix(v.Name, prefix); ok {
			out[idx] = v
		}
	}
	return out
}

// walkColumn walks one column and returns it keyed by row index.
func walkColumn(s session, col string) (map[string]gosnmp.SnmpPDU, error) {
	rows, err := s.Walk(col)
	if err != nil {
		return nil, err
	}
	return column(rows, col), nil
}

// enterprise extracts the private enterprise number from a sysObjectID.
func enterprise(sysObjectID string) int {
	rest, ok := strings.CutPrefix(norm(sysObjectID), "1.3.6.1.4.1.")
	if !ok {
		return 0
	}
	first, _, _ := strings.Cut(rest, ".")
	n, err := strconv.Atoi(first)
	if err != nil {
		return 0
	}
	return n
}

func formatUptime(ticks int64) string {
	d := time.Duration(ticks) * 10 * time.Millisecond
	days := int(d / (24 * time.Hour))
	d -= time.Duration(days) * 24 * time.Hour
	return fmt.Sprintf("%dd %dh %dm", days, int(d/time.Hour), int((d%time.Hour)/time.Minute))
}
