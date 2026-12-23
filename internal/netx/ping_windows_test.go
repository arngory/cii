package netx

import (
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/arngory/cii/internal/ledger"
)

func pingerTo(t *testing.T, host string, src netip.Addr) *Pinger {
	t.Helper()
	noProxy(t)
	n := New(Options{Timeout: time.Second, Source: src}, NewPolicy(Rule{Module: "m", Pattern: host}), ledger.New())
	p, err := n.Pinger("m", host, netip.MustParseAddr(host))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPingLoopback(t *testing.T) {
	for _, src := range []netip.Addr{{}, netip.MustParseAddr("127.0.0.1")} {
		if r, err := pingerTo(t, "127.0.0.1", src).Ping(1472, 64, time.Second); err != nil || !r.Answered || r.TooBig {
			t.Errorf("from %v = %+v, %v", src, r, err)
		}
	}
}

func TestPingWithoutFragmentation(t *testing.T) {
	mtu, err := strconv.Atoi(os.Getenv("CII_TEST_NARROW_MTU"))
	if err != nil {
		t.Skip("needs a narrow interface prepared by the CI workflow")
	}
	p := pingerTo(t, "192.0.2.1", netip.Addr{})
	if r, err := p.Ping(mtu-28, 64, time.Second); err != nil || r.Answered || r.TooBig {
		t.Errorf("%d bytes through MTU %d = %+v, %v", mtu, mtu, r, err)
	}
	if r, err := p.Ping(mtu-27, 64, time.Second); err != nil || !r.TooBig {
		t.Errorf("%d bytes through MTU %d = %+v, %v", mtu+1, mtu, r, err)
	}
}
