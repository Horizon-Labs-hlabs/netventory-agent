//go:build linux

package netscan

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func attr(typ uint16, val []byte) []byte {
	l := unix.SizeofRtAttr + len(val)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b[0:2], uint16(l)) //nolint:gosec // test data
	binary.NativeEndian.PutUint16(b[2:4], typ)
	copy(b[4:], val)
	return b
}

func TestParseNdMsg(t *testing.T) {
	msg := make([]byte, unix.SizeofNdMsg)
	msg[0] = unix.AF_INET
	binary.NativeEndian.PutUint32(msg[4:8], 2)
	binary.NativeEndian.PutUint16(msg[8:10], unix.NUD_REACHABLE)
	msg = append(msg, attr(unix.NDA_DST, []byte{192, 168, 1, 9})...)
	msg = append(msg, attr(unix.NDA_LLADDR, []byte{0x00, 0x11, 0x32, 1, 2, 3})...)
	a, n, ok := parseNdMsg(msg)
	if !ok || a.String() != "192.168.1.9" || n.MAC.String() != "00:11:32:01:02:03" || !n.Reachable {
		t.Fatal(a, n, ok)
	}
	binary.NativeEndian.PutUint16(msg[8:10], unix.NUD_FAILED)
	if _, _, ok := parseNdMsg(msg); ok {
		t.Fatal("failed entries must be skipped")
	}
}
