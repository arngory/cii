package netx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type ICMPConn struct {
	n        *Net
	module   string
	conn     net.PacketConn
	p4       *ipv4.PacketConn
	p6       *ipv6.PacketConn
	v6       bool
	datagram bool
	mu       sync.Mutex
	allowed  map[netip.Addr]bool
}

func (n *Net) ListenICMP(module string, v6 bool) (*ICMPConn, error) {
	if n.proxied {
		return nil, ErrProxyRaw
	}
	network, src := "ip4:icmp", "0.0.0.0"
	if v6 {
		network, src = "ip6:ipv6-icmp", "::"
	}
	if s := n.opts.Source; s.IsValid() && s.Is4() != v6 {
		src = s.String()
	}
	c, err := (&net.ListenConfig{Control: n.control()}).ListenPacket(context.Background(), network, src)
	if err != nil {
		return nil, err
	}
	return newICMPConn(n, module, c, v6, false), nil
}

func (n *Net) ListenEcho(module string, v6 bool) (*ICMPConn, error) {
	c, err := n.ListenICMP(module, v6)
	if err == nil || !errors.Is(err, os.ErrPermission) {
		return c, err
	}
	pc, derr := n.datagramICMP(v6)
	if derr != nil {
		return nil, err
	}
	return newICMPConn(n, module, pc, v6, true), nil
}

func newICMPConn(n *Net, module string, c net.PacketConn, v6, datagram bool) *ICMPConn {
	ic := &ICMPConn{n: n, module: module, conn: c, v6: v6, datagram: datagram, allowed: map[netip.Addr]bool{}}
	if v6 {
		ic.p6 = ipv6.NewPacketConn(c)
	} else {
		ic.p4 = ipv4.NewPacketConn(c)
	}
	return ic
}

func (c *ICMPConn) Datagram() bool { return c.datagram }

func (c *ICMPConn) DontFragment() error {
	sc, ok := c.conn.(syscall.Conn)
	if !ok {
		return ErrNoDontFragment
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	return dontFragment(rc, c.v6)
}

func (c *ICMPConn) Allow(host string, ip netip.Addr) error {
	if _, err := c.n.allowAddr(c.module, host, ip, "icmp"); err != nil {
		return err
	}
	c.mu.Lock()
	c.allowed[ip.Unmap()] = true
	c.mu.Unlock()
	return nil
}

func (c *ICMPConn) WriteTo(b []byte, ip netip.Addr, ttl int) error {
	c.mu.Lock()
	ok := c.allowed[ip.Unmap()]
	c.mu.Unlock()
	if !ok {
		return ErrAddrNotOfHost
	}
	var err error
	if c.v6 {
		err = c.p6.SetHopLimit(ttl)
	} else {
		err = c.p4.SetTTL(ttl)
	}
	if err != nil {
		return err
	}
	var to net.Addr = &net.IPAddr{IP: ip.AsSlice()}
	if c.datagram {
		to = &net.UDPAddr{IP: ip.AsSlice()}
	}
	_, err = c.conn.WriteTo(b, to)
	return err
}

func (c *ICMPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	var n int
	var peer net.Addr
	var err error
	if (runtime.GOOS == "darwin" || runtime.GOOS == "ios") && c.p4 != nil {
		n, _, peer, err = c.p4.ReadFrom(b)
	} else {
		n, peer, err = c.conn.ReadFrom(b)
	}
	if u, ok := peer.(*net.UDPAddr); ok {
		peer = &net.IPAddr{IP: u.IP, Zone: u.Zone}
	}
	return n, peer, err
}

var ErrNoDontFragment = errors.New("sending without fragmentation is not supported on this system")

func EchoInner(data []byte, v6 bool) (id, seq int, ok bool) {
	ihl, echo := 40, byte(128)
	if v6 {
		if len(data) < 48 || data[6] != 58 {
			return 0, 0, false
		}
	} else {
		if len(data) < 20 {
			return 0, 0, false
		}
		ihl, echo = int(data[0]&0x0f)*4, 8
		if len(data) < ihl+8 || data[9] != 1 {
			return 0, 0, false
		}
	}
	icmpHdr := data[ihl:]
	if icmpHdr[0] != echo {
		return 0, 0, false
	}
	return int(icmpHdr[4])<<8 | int(icmpHdr[5]), int(icmpHdr[6])<<8 | int(icmpHdr[7]), true
}

func (c *ICMPConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

func (c *ICMPConn) Close() error { return c.conn.Close() }
