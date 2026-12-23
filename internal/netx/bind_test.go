package netx

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/icmp"

	"golang.org/x/net/ipv4"

	"github.com/arngory/cii/internal/ledger"
)

func TestBindToDevice(t *testing.T) {
	noProxy(t)
	if runtime.GOOS != "linux" {
		t.Skip("device binding is checked on Linux")
	}
	lo := ""
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 {
			lo = ifc.Name
		}
	}
	if lo == "" {
		t.Skip("no loopback interface")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	policy := NewPolicy(Rule{Module: "m", Pattern: "127.0.0.1"})
	n := New(Options{Family: IPv4, Timeout: time.Second, Iface: lo, Source: netip.MustParseAddr("127.0.0.1")}, policy, ledger.New())
	if n.device != lo || n.DeviceError() != nil {
		t.Skipf("binding to %s is not permitted here: %v", lo, n.DeviceError())
	}
	c, err := n.Dial(context.Background(), "m", "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial through the bound device: %v", err)
	}
	c.Close()
	u, err := n.ListenUDP("m")
	if err != nil {
		t.Fatalf("UDP socket on the bound device: %v", err)
	}
	u.Close()

	missing := New(Options{Family: IPv4, Timeout: time.Second, Iface: "cii-no-such-if0"}, policy, ledger.New())
	if missing.device != "" || missing.DeviceError() == nil {
		t.Errorf("a missing interface was bound: %q, %v", missing.device, missing.DeviceError())
	}
	withSource := New(Options{Family: IPv4, Timeout: time.Second, Iface: "cii-no-such-if0", Source: netip.MustParseAddr("127.0.0.1")}, policy, ledger.New())
	if note := withSource.DeviceNote(); strings.Contains(note, "127.0.0.1") || !strings.Contains(note, "only the source address is bound (") {
		t.Errorf("the note leaks the source address past --mask: %q", note)
	}
	if c, err := missing.Dial(context.Background(), "m", "tcp", ln.Addr().String()); err != nil {
		t.Errorf("the fallback to the source address should still dial: %v", err)
	} else {
		c.Close()
	}
	if plain := New(Options{Family: IPv4}, policy, ledger.New()); plain.device != "" || plain.DeviceError() != nil || plain.control() != nil {
		t.Error("a run without --iface binds to a device")
	}
	if err := missing.DeviceError(); err != nil && strings.Contains(err.Error(), "not supported") {
		t.Errorf("Linux reported device binding as unsupported: %v", err)
	}
}

func TestBoundICMPAndSystemResolver(t *testing.T) {
	noProxy(t)
	if runtime.GOOS != "linux" {
		t.Skip("device binding is checked on Linux")
	}
	policy := NewPolicy(Rule{Module: "m", Pattern: "127.0.0.1"})
	n := New(Options{Family: IPv4, Timeout: time.Second, Iface: "lo", Source: netip.MustParseAddr("127.0.0.1")}, policy, ledger.New())
	if n.device != "lo" {
		t.Skipf("binding to lo is not permitted here: %v", n.DeviceError())
	}
	if n.system == net.DefaultResolver || n.resolver != n.system {
		t.Error("a bound device left name lookups on the unbound default resolver")
	}
	c, err := n.ListenICMP("m", false)
	if err != nil {
		t.Skipf("no raw ICMP socket here: %v", err)
	}
	defer c.Close()
	if err := c.Allow("127.0.0.1", netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	msg, _ := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 0x5c11, Seq: 7, Data: []byte("cii")}}).Marshal(nil)
	if err := c.WriteTo(msg, netip.MustParseAddr("127.0.0.1"), 64); err != nil {
		t.Fatalf("send through the bound ICMP socket: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	for {
		size, _, err := c.ReadFrom(buf)
		if err != nil {
			t.Fatalf("no echo reply on the bound socket: %v", err)
		}
		if m, err := icmp.ParseMessage(1, buf[:size]); err == nil && m.Type == ipv4.ICMPTypeEchoReply {
			break
		}
	}

	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagUp == 0 || len(addrs) == 0 {
			continue
		}
		other := New(Options{Family: IPv4, Timeout: time.Second, Iface: ifc.Name}, policy, ledger.New())
		if other.device == "" {
			continue
		}
		conn, err := other.systemDial(context.Background(), "udp", "127.0.0.53:53")
		if err != nil {
			t.Errorf("a local stub resolver became unreachable when bound to %s: %v", ifc.Name, err)
		} else {
			conn.Close()
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if conn, err := other.Dial(context.Background(), "m", "tcp", ln.Addr().String()); err != nil {
			t.Errorf("a loopback server became unreachable when bound to %s: %v", ifc.Name, err)
		} else {
			conn.Close()
		}
		break
	}
}
