package netscan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Ping modes, best first.
const (
	modePrivileged   = "icmp-raw"   // raw socket, needs CAP_NET_RAW
	modeUnprivileged = "icmp-dgram" // ping socket, needs net.ipv4.ping_group_range
	modeTCP          = "tcp-connect"
)

type echoReply struct{ ttl int }

type pendingKey struct {
	addr netip.Addr
	seq  uint16
}

// icmpPinger sends ICMPv4 echo requests over one shared socket and
// demultiplexes replies by source address and sequence number.
type icmpPinger struct {
	conn       *icmp.PacketConn
	pc         *ipv4.PacketConn
	privileged bool
	id         int
	seq        atomic.Uint32

	mu      sync.Mutex
	pending map[pendingKey]chan echoReply
	closed  chan struct{}
}

// openICMP tries a raw socket first, then an unprivileged ping socket.
func openICMP() (*icmpPinger, error) {
	p := &icmpPinger{pending: map[pendingKey]chan echoReply{}, closed: make(chan struct{}), id: os.Getpid() & 0xffff}
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err == nil {
		p.privileged = true
	} else {
		conn, err = icmp.ListenPacket("udp4", "0.0.0.0")
		if err != nil {
			return nil, err
		}
	}
	p.conn = conn
	p.pc = conn.IPv4PacketConn()
	if p.pc != nil {
		_ = p.pc.SetControlMessage(ipv4.FlagTTL, true)
	}
	go p.readLoop()
	return p, nil
}

func (p *icmpPinger) mode() string {
	if p.privileged {
		return modePrivileged
	}
	return modeUnprivileged
}

func (p *icmpPinger) Close() {
	select {
	case <-p.closed:
	default:
		close(p.closed)
		_ = p.conn.Close()
	}
}

func (p *icmpPinger) readLoop() {
	buf := make([]byte, 1500)
	for {
		var (
			n    int
			ttl  int
			peer net.Addr
			err  error
		)
		if p.pc != nil {
			var cm *ipv4.ControlMessage
			n, cm, peer, err = p.pc.ReadFrom(buf)
			if cm != nil {
				ttl = cm.TTL
			}
		} else {
			n, peer, err = p.conn.ReadFrom(buf)
		}
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		data := buf[:n]
		// Some platforms deliver raw ICMP with the IPv4 header; ICMP type 0x45
		// does not exist, so a version-4 nibble identifies the header.
		if n >= ipv4.HeaderLen && data[0]>>4 == 4 {
			if hl := int(data[0]&0x0f) * 4; hl >= ipv4.HeaderLen && hl < n {
				if ttl == 0 {
					ttl = int(data[8])
				}
				data = data[hl:]
			}
		}
		msg, err := icmp.ParseMessage(1, data)
		if err != nil || msg.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := msg.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		// Ping sockets rewrite the identifier to the local port; raw sockets
		// see every reply on the host, so check our identifier there.
		if p.privileged && echo.ID != p.id {
			continue
		}
		var ip net.IP
		switch a := peer.(type) {
		case *net.IPAddr:
			ip = a.IP
		case *net.UDPAddr:
			ip = a.IP
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		k := pendingKey{addr.Unmap(), uint16(echo.Seq)} //nolint:gosec // sequence numbers are 16 bit on the wire
		p.mu.Lock()
		ch := p.pending[k]
		delete(p.pending, k)
		p.mu.Unlock()
		if ch != nil {
			ch <- echoReply{ttl: ttl}
		}
	}
}

// Ping sends one echo request and waits for the reply.
func (p *icmpPinger) Ping(ctx context.Context, addr netip.Addr, timeout time.Duration) (bool, int) {
	if !addr.Is4() {
		return false, 0
	}
	seq := uint16(p.seq.Add(1)) //nolint:gosec // wraps intentionally
	k := pendingKey{addr, seq}
	ch := make(chan echoReply, 1)
	p.mu.Lock()
	p.pending[k] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, k)
		p.mu.Unlock()
	}()
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: p.id, Seq: int(seq), Data: []byte("netventory-agent")}}
	b, err := msg.Marshal(nil)
	if err != nil {
		return false, 0
	}
	var dst net.Addr = &net.IPAddr{IP: addr.AsSlice()}
	if !p.privileged {
		dst = &net.UDPAddr{IP: addr.AsSlice()}
	}
	if _, err := p.conn.WriteTo(b, dst); err != nil {
		return false, 0
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case r := <-ch:
		return true, r.ttl
	case <-t.C:
		return false, 0
	case <-ctx.Done():
		return false, 0
	}
}

// tcpAlive reports whether any of ports accepts or actively refuses a TCP
// connection (a RST proves the host is up). It returns the first open port.
func tcpAlive(ctx context.Context, addr netip.Addr, ports []int, timeout time.Duration) (alive bool, open int) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type res struct {
		alive bool
		open  int
	}
	ch := make(chan res, len(ports))
	for _, port := range ports {
		go func(port int) {
			ok, refused := dialTCP(ctx, addr, port)
			switch {
			case ok:
				ch <- res{true, port}
			case refused:
				ch <- res{true, 0}
			default:
				ch <- res{}
			}
		}(port)
	}
	for range ports {
		r := <-ch
		if r.alive {
			return true, r.open
		}
	}
	return false, 0
}

// dialTCP performs a full TCP connect and closes immediately.
func dialTCP(ctx context.Context, addr netip.Addr, port int) (open, refused bool) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
	if err == nil {
		_ = c.Close()
		return true, false
	}
	return false, errors.Is(err, syscall.ECONNREFUSED)
}
