package snmp

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

// mockSession serves a walk fixture. Format, one object per line:
//
//	<oid> <type> <value>
//
// types: s string, x hex bytes, i integer, g gauge32, c counter64,
// t timeticks, o object identifier, a ip address. '#' starts a comment.
type mockSession struct {
	pdus []gosnmp.SnmpPDU // sorted by OID
	byID map[string]gosnmp.SnmpPDU
}

func loadFixture(t *testing.T, name string) *mockSession {
	t.Helper()
	f, err := os.Open("testdata/" + name) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	m := &mockSession{byID: map[string]gosnmp.SnmpPDU{}}
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		txt := strings.TrimSpace(sc.Text())
		if txt == "" || strings.HasPrefix(txt, "#") {
			continue
		}
		parts := strings.SplitN(txt, " ", 3)
		if len(parts) < 2 {
			t.Fatalf("%s:%d: malformed", name, line)
		}
		val := ""
		if len(parts) == 3 {
			val = parts[2]
		}
		p, err := makePDU(norm(parts[0]), parts[1], val)
		if err != nil {
			t.Fatalf("%s:%d: %v", name, line, err)
		}
		m.byID[p.Name] = p
		m.pdus = append(m.pdus, p)
	}
	keys := make([]string, len(m.pdus))
	for i, p := range m.pdus {
		keys[i] = p.Name
	}
	sortIndexes(keys)
	m.pdus = m.pdus[:0]
	for _, k := range keys {
		m.pdus = append(m.pdus, m.byID[k])
	}
	return m
}

func makePDU(oid, typ, val string) (gosnmp.SnmpPDU, error) {
	p := gosnmp.SnmpPDU{Name: oid}
	switch typ {
	case "s":
		p.Type, p.Value = gosnmp.OctetString, []byte(val)
	case "x":
		b, err := hex.DecodeString(strings.ReplaceAll(val, ":", ""))
		if err != nil {
			return p, err
		}
		p.Type, p.Value = gosnmp.OctetString, b
	case "i":
		n, err := strconv.Atoi(val)
		if err != nil {
			return p, err
		}
		p.Type, p.Value = gosnmp.Integer, n
	case "g", "t", "c":
		n, err := strconv.ParseUint(val, 10, 64)
		if err != nil {
			return p, err
		}
		switch typ {
		case "g":
			p.Type, p.Value = gosnmp.Gauge32, uint(n)
		case "t":
			p.Type, p.Value = gosnmp.TimeTicks, uint32(n) //nolint:gosec // test data
		default:
			p.Type, p.Value = gosnmp.Counter64, n
		}
	case "o":
		p.Type, p.Value = gosnmp.ObjectIdentifier, "."+val
	case "a":
		p.Type, p.Value = gosnmp.IPAddress, val
	default:
		return p, fmt.Errorf("unknown type %q", typ)
	}
	return p, nil
}

func (m *mockSession) Get(oids ...string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	for _, o := range oids {
		if p, ok := m.byID[norm(o)]; ok {
			out[p.Name] = p
		}
	}
	return out, nil
}

func (m *mockSession) Walk(root string) ([]gosnmp.SnmpPDU, error) {
	prefix := norm(root) + "."
	var out []gosnmp.SnmpPDU
	for _, p := range m.pdus {
		if strings.HasPrefix(p.Name, prefix) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *mockSession) Close() error { return nil }
