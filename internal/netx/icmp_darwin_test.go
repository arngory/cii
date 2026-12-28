package netx

import (
	"errors"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/arngory/cii/internal/ledger"
)

func TestEchoThroughNarrowInterface(t *testing.T) {
	mtu, err := strconv.Atoi(os.Getenv("CII_TEST_NARROW_MTU"))
	if err != nil {
		t.Skip("needs a narrow interface prepared by the CI workflow")
	}
	noProxy(t)
	for _, c := range []struct {
		host   string
		header int
		typ    icmp.Type
	}{
		{"192.0.2.1", 28, ipv4.ICMPTypeEcho},
		{"2001:db8::1", 48, ipv6.ICMPTypeEchoRequest},
	} {
		ip := netip.MustParseAddr(c.host)
		n := New(Options{Timeout: time.Second}, NewPolicy(Rule{Module: "m", Pattern: c.host}), ledger.New())
		conn, err := n.ListenEcho("m", ip.Is6())
		if err != nil {
			t.Fatalf("%s: %v", c.host, err)
		}
		defer conn.Close()
		if err := conn.Allow(c.host, ip); err != nil {
			t.Fatal(err)
		}
		err = conn.DontFragment()
		if ip.Is6() && conn.Datagram() {
			if !errors.Is(err, os.ErrPermission) {
				t.Errorf("%s: forbidding fragmentation without root: %v, want a permission error", c.host, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.host, err)
		}
		send := func(size int) error {
			b, err := (&icmp.Message{Type: c.typ, Body: &icmp.Echo{ID: 1, Seq: 1, Data: make([]byte, size-c.header)}}).Marshal(nil)
			if err != nil {
				t.Fatal(err)
			}
			return conn.WriteTo(b, ip, 64)
		}
		if err := send(mtu); err != nil {
			t.Errorf("%s (datagram %v): %d bytes through MTU %d: %v", c.host, conn.Datagram(), mtu, mtu, err)
		}
		if err := send(mtu + 1); !IsTooBig(err) {
			t.Errorf("%s (datagram %v): %d bytes through MTU %d: %v, want too big", c.host, conn.Datagram(), mtu+1, mtu, err)
		}
	}
}
