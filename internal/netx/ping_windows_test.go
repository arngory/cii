package netx

import (
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/arngory/cii/internal/ledger"
)

func TestPingWithoutFragmentation(t *testing.T) {
	noProxy(t)
	mtu, _ := strconv.Atoi(os.Getenv("CII_TEST_LOOPBACK_MTU"))
	policy := NewPolicy(Rule{Module: "m", Pattern: "127.0.0.1"}, Rule{Module: "m", Pattern: "::1"})
	for host, header := range map[string]int{"127.0.0.1": 28, "::1": 48} {
		ip := netip.MustParseAddr(host)
		for _, src := range []netip.Addr{{}, ip} {
			p, err := New(Options{Timeout: time.Second, Source: src}, policy, ledger.New()).Pinger("m", host, ip)
			if err != nil {
				t.Fatal(err)
			}
			if r, err := p.Ping(1280-header, 64, time.Second); err != nil || !r.Answered || r.TooBig {
				t.Errorf("%s from %v: 1280 bytes = %+v, %v", host, src, r, err)
			}
			if mtu == 0 {
				continue
			}
			for range 2 {
				if r, err := p.Ping(mtu-header, 64, time.Second); err != nil || !r.Answered {
					t.Errorf("%s from %v: %d bytes through MTU %d = %+v, %v", host, src, mtu, mtu, r, err)
				}
				if r, err := p.Ping(mtu+1-header, 64, time.Second); err != nil || !r.TooBig {
					t.Errorf("%s from %v: %d bytes through MTU %d = %+v, %v", host, src, mtu+1, mtu, r, err)
				}
			}
		}
	}
}
