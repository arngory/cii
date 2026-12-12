package netx

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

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
	if n.BoundDevice() != lo || n.DeviceError() != nil {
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
	if missing.BoundDevice() != "" || missing.DeviceError() == nil {
		t.Errorf("a missing interface was bound: %q, %v", missing.BoundDevice(), missing.DeviceError())
	}
	if c, err := missing.Dial(context.Background(), "m", "tcp", ln.Addr().String()); err != nil {
		t.Errorf("the fallback to the source address should still dial: %v", err)
	} else {
		c.Close()
	}
	if plain := New(Options{Family: IPv4}, policy, ledger.New()); plain.BoundDevice() != "" || plain.DeviceError() != nil || plain.control() != nil {
		t.Error("a run without --iface binds to a device")
	}
	if err := missing.DeviceError(); err != nil && strings.Contains(err.Error(), "not supported") {
		t.Errorf("Linux reported device binding as unsupported: %v", err)
	}
}
