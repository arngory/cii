package netx

import (
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/arngory/cii/internal/ledger"
)

func pingerTo(t *testing.T, host string, src netip.Addr) (*Pinger, int) {
	t.Helper()
	noProxy(t)
	ip := netip.MustParseAddr(host)
	n := New(Options{Timeout: time.Second, Source: src}, NewPolicy(Rule{Module: "m", Pattern: host}), ledger.New())
	p, err := n.Pinger("m", host, ip)
	if err != nil {
		t.Fatal(err)
	}
	if ip.Is4() {
		return p, 28
	}
	return p, 48
}

func TestPingLoopback(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		for _, src := range []netip.Addr{{}, netip.MustParseAddr(host)} {
			p, header := pingerTo(t, host, src)
			if r, err := p.Ping(1500-header, 64, time.Second); err != nil || !r.Answered || r.TooBig {
				t.Errorf("%s from %v = %+v, %v", host, src, r, err)
			}
		}
	}
}

func TestPingWithoutFragmentation(t *testing.T) {
	mtu, err := strconv.Atoi(os.Getenv("CII_TEST_NARROW_MTU"))
	if err != nil {
		t.Skip("needs a narrow interface prepared by the CI workflow")
	}
	for _, host := range []string{"192.0.2.1", "2001:db8::1"} {
		p, header := pingerTo(t, host, netip.Addr{})
		if r, err := p.Ping(mtu-header, 64, time.Second); err != nil || r.Answered || r.TooBig {
			t.Errorf("%s: %d bytes through MTU %d = %+v, %v", host, mtu, mtu, r, err)
		}
		if r, err := p.Ping(mtu+1-header, 64, time.Second); err != nil || !r.TooBig {
			t.Errorf("%s: %d bytes through MTU %d = %+v, %v", host, mtu+1, mtu, r, err)
		}
	}
}
