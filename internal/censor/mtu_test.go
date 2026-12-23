package censor

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/arngory/cii/internal/ledger"
	"github.com/arngory/cii/internal/netx"
	"github.com/arngory/cii/internal/probe"
)

type fakePath struct {
	path, local int
	notice      bool
	rounds      int
	sent        int
	lost        map[int]int
	unsent      int
}

func (f *fakePath) round(_ context.Context, sizes []int) (mtuRound, error) {
	f.rounds++
	f.sent += len(sizes)
	got := mtuRound{answered: map[int]bool{}, local: map[int]bool{}, sent: map[int]bool{}}
	for _, s := range sizes {
		if f.local == 0 || s <= f.local {
			got.sent[s] = f.unsent == 0 || s < f.unsent
			if !got.sent[s] {
				continue
			}
		}
		switch {
		case f.local > 0 && s > f.local:
			got.local[s] = true
		case s <= f.path && f.lost[s] > 0:
			f.lost[s]--
		case s <= f.path:
			got.answered[s] = true
		case s > f.path && f.notice:
			got.noticed, got.noticeMTU = true, f.path
		}
	}
	return got, nil
}

func TestMTUBetween(t *testing.T) {
	got := mtuBetween(1360, 1380, 8)
	if len(got) != 8 || !slices.IsSortedFunc(got, func(a, b int) int { return b - a }) || got[0] >= 1380 || got[7] <= 1360 {
		t.Errorf("between 1360 and 1380 = %v", got)
	}
	if got := mtuBetween(1371, 1373, 8); !slices.Equal(got, []int{1372}) {
		t.Errorf("one size left = %v", got)
	}
	if got := mtuBetween(1400, 1405, 8); !slices.Equal(got, []int{1404, 1403, 1402, 1401}) {
		t.Errorf("a short gap is probed whole = %v", got)
	}
	if got := mtuBetween(1400, 1401, 8); len(got) != 0 {
		t.Errorf("nothing between neighbours = %v", got)
	}
	if got := mtuStart(1420, 1280); got[0] != 1420 || slices.Contains(got, 1500) || slices.Contains(got, 1200) || !slices.Contains(got, 1280) {
		t.Errorf("start below a 1420 interface for IPv6 = %v", got)
	}
}

func TestSearchMTU(t *testing.T) {
	for _, c := range []struct {
		name       string
		top, floor int
		path       fakePath
		datagram   bool
		iface      string
		best       int
		status     probe.Status
		reason     string
	}{
		{"full size", 1500, 576, fakePath{path: 1500}, false, "eth0", 1500, probe.Yes, "1500 bytes: full-size packets get through"},
		{"router reports", 1500, 576, fakePath{path: 1420, notice: true}, false, "eth0", 1420, probe.Yes, `1420 bytes; larger packets get an ICMP "too big" notice (MTU 1420), so path MTU discovery works`},
		{"black hole", 1500, 576, fakePath{path: 1372}, false, "eth0", 1372, probe.Partial, "1372 bytes; larger packets vanish without an ICMP notice, so path MTU discovery cannot work (black hole)"},
		{"far below the grid", 1500, 576, fakePath{path: 650}, false, "eth0", 650, probe.Partial, "650 bytes;"},
		{"ping socket", 1500, 1280, fakePath{path: 1400}, true, "eth0", 1400, probe.Yes, "1400 bytes; larger packets do not get through"},
		{"tunnel interface", 1420, 576, fakePath{path: 1500}, false, "wg0", 1420, probe.Yes, "1420 bytes, the MTU of wg0 itself"},
		{"local stack", 1500, 576, fakePath{path: 1500, local: 1400}, false, "", 1400, probe.Yes, "1400 bytes, as much as this host sends"},
		{"lost once", 1500, 576, fakePath{path: 1500, lost: map[int]int{1500: 1}}, false, "eth0", 1500, probe.Yes, "1500 bytes: full-size"},
		{"lost twice", 1500, 576, fakePath{path: 1500, lost: map[int]int{1500: 2}}, false, "eth0", 1499, probe.Partial, "1499 bytes;"},
	} {
		p := c.path
		s, err := searchMTU(context.Background(), c.top, c.floor, p.round)
		if err != nil || s.best != c.best || s.ceiling != s.best+1 {
			t.Errorf("%s: search = %+v, %v; want %d", c.name, s, err, c.best)
			continue
		}
		if p.rounds > mtuRounds || p.sent > len(mtuSizes)+1+(mtuRounds-1)*mtuPerRound {
			t.Errorf("%s: %d rounds, %d sizes", c.name, p.rounds, p.sent)
		}
		if status, reason := mtuVerdict(s, c.top, c.iface, c.datagram); status != c.status || !strings.HasPrefix(reason, c.reason) {
			t.Errorf("%s: verdict = %s %q", c.name, status, reason)
		}
	}
	cut := fakePath{path: 1500, unsent: 1400}
	if s, _ := searchMTU(context.Background(), 1500, 576, cut.round); s.silent || s.best >= 1400 {
		t.Errorf("sizes that never left were taken as lost: %+v", s)
	}
	silent := fakePath{path: 0}
	if s, _ := searchMTU(context.Background(), 1500, 576, silent.round); s.best != 0 || silent.rounds != 1 {
		t.Errorf("nothing answered = %+v after %d rounds", s, silent.rounds)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s, _ := searchMTU(ctx, 1500, 576, (&fakePath{path: 1500}).round); s.best != 0 {
		t.Errorf("a cancelled run probed: %+v", s)
	}
	if _, err := searchMTU(context.Background(), 1500, 576, func(context.Context, []int) (mtuRound, error) { return mtuRound{}, errors.New("unreachable") }); err == nil {
		t.Error("a send failure was dropped")
	}
	partial := mtuSearch{best: 1400, ceiling: 1410, silent: true}
	if _, reason := mtuVerdict(partial, 1500, "eth0", true); !strings.HasPrefix(reason, "1400 to 1409 bytes;") {
		t.Errorf("unfinished search = %q", reason)
	}
}

func TestEchoProberParsesReplies(t *testing.T) {
	dst := netip.MustParseAddr("192.0.2.1")
	p := &echoProber{dst: dst, id: 0x1234, token: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, wake: make(chan struct{}, 1),
		sizeOf: map[int]int{7: 1500, 8: 1400}, sentAt: map[int]time.Time{7: time.Now(), 8: time.Now()}, answered: map[int]bool{}}
	from := &net.IPAddr{IP: dst.AsSlice()}
	reply := func(id, seq int, data []byte) []byte {
		b, _ := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: id, Seq: seq, Data: data}}).Marshal(nil)
		return b
	}
	payload := append(p.token[:], 0, 0)
	p.handle(reply(0x1234, 8, payload[:4]), from, time.Now())
	p.handle(reply(0x4321, 8, payload), from, time.Now())
	p.handle(reply(0x1234, 8, payload), &net.IPAddr{IP: net.IPv4(198, 51, 100, 1)}, time.Now())
	p.handle(reply(0x1234, 9, payload), from, time.Now())
	if len(p.answered) != 0 {
		t.Fatalf("foreign replies were taken: %v", p.answered)
	}
	p.handle(reply(0x1234, 8, payload), from, time.Now())
	if !p.answered[1400] || p.answered[1500] {
		t.Errorf("answered = %v", p.answered)
	}
	p.datagram = true
	p.handle(reply(0x4321, 7, payload), from, time.Now())
	if !p.answered[1500] {
		t.Error("a ping socket reply with the kernel's identifier was dropped")
	}

	inner := make([]byte, 28)
	inner[0], inner[9] = 0x45, 1
	copy(inner[20:], []byte{8, 0, 0, 0, 0x12, 0x34, 0, 7})
	unreach := func(code byte, mtu uint16, data []byte) []byte {
		b := append([]byte{3, code, 0, 0, 0, 0, 0, 0}, data...)
		binary.BigEndian.PutUint16(b[6:], mtu)
		return b
	}
	p.handle(unreach(1, 1400, inner), from, time.Now())
	stranger := append([]byte(nil), inner...)
	stranger[24], stranger[25] = 0x43, 0x21
	p.handle(unreach(4, 1400, stranger), from, time.Now())
	if p.noticed {
		t.Fatal("a host-unreachable or someone else's notice counted")
	}
	p.handle(unreach(4, 1452, inner), &net.IPAddr{IP: net.IPv4(198, 51, 100, 1)}, time.Now())
	p.handle(unreach(4, 1400, inner), &net.IPAddr{IP: net.IPv4(198, 51, 100, 2)}, time.Now())
	if !p.noticed || p.noticeMTU != 1400 {
		t.Errorf("fragmentation needed = %v %d", p.noticed, p.noticeMTU)
	}

	p6 := &echoProber{dst: netip.MustParseAddr("2001:db8::1"), v6: true, id: 0x1234, wake: make(chan struct{}, 1), sizeOf: map[int]int{7: 1500}, answered: map[int]bool{}}
	inner6 := make([]byte, 48)
	inner6[0], inner6[6] = 0x60, 58
	copy(inner6[40:], []byte{128, 0, 0, 0, 0x12, 0x34, 0, 7})
	ptb, _ := (&icmp.Message{Type: ipv6.ICMPTypePacketTooBig, Body: &icmp.PacketTooBig{MTU: 1280, Data: inner6}}).Marshal(nil)
	p6.handle(ptb, &net.IPAddr{IP: net.ParseIP("2001:db8::2")}, time.Now())
	if !p6.noticed || p6.noticeMTU != 1280 {
		t.Errorf("packet too big = %v %d", p6.noticed, p6.noticeMTU)
	}
}

func TestPathMTUOverLoopback(t *testing.T) {
	noProxyEnv(t)
	if !netx.CanDontFragment() && !netx.HasPingAPI {
		t.Skip("no sending without fragmentation here")
	}
	saved := mtuTargets
	defer func() { mtuTargets = saved }()
	mtuTargets = map[netx.Family]string{netx.IPv4: "127.0.0.1", netx.IPv6: "::1"}
	led := ledger.New()
	n := netx.New(netx.Options{Family: netx.IPv4, Timeout: time.Second, Source: netip.MustParseAddr("127.0.0.1")}, netx.NewPolicy(Rules(Options{Modes: []string{"transport"}})...), led)
	if !netx.HasPingAPI {
		probeConn, err := n.ListenEcho(Module, false)
		if errors.Is(err, os.ErrPermission) {
			t.Skip("neither raw ICMP nor ping sockets are allowed here")
		}
		if err != nil {
			t.Fatal(err)
		}
		probeConn.Close()
	}
	res := newRunner(n, Options{}).pathMTU(context.Background())
	if res.Status != probe.Yes || res.Reason != "1500 bytes: full-size packets get through" || res.Detail != "127.0.0.1" || res.Service != "Path MTU" {
		t.Errorf("loopback path = %+v", res)
	}
	icmpSeen := false
	for _, e := range led.Entries() {
		icmpSeen = icmpSeen || e.Proto == "icmp" && e.Host == "127.0.0.1"
	}
	if !icmpSeen {
		t.Errorf("no ICMP contact in the ledger: %+v", led.Entries())
	}
	closed := netx.New(netx.Options{Family: netx.IPv4, Timeout: time.Second}, netx.NewPolicy(), ledger.New())
	if res := newRunner(closed, Options{}).pathMTU(context.Background()); res.Status != probe.Failed || !strings.Contains(res.Reason, "blocked by policy") {
		t.Errorf("undeclared target = %+v", res)
	}
}

func TestPingProber(t *testing.T) {
	path := func(mtu int, notice bool) func(int, int, time.Duration) (netx.PingResult, error) {
		return func(payload, ttl int, wait time.Duration) (netx.PingResult, error) {
			if ttl != mtuTTL || wait <= 0 {
				t.Errorf("ttl %d, wait %v", ttl, wait)
			}
			fits := payload+28 <= mtu
			return netx.PingResult{Answered: fits, TooBig: !fits && notice, RTT: 20 * time.Millisecond}, nil
		}
	}
	for _, c := range []struct {
		mtu    int
		notice bool
		status probe.Status
		reason string
	}{
		{1500, false, probe.Yes, "1500 bytes: full-size packets get through"},
		{1420, true, probe.Yes, `1420 bytes; larger packets get an ICMP "too big" notice, so path MTU discovery works`},
		{1372, false, probe.Partial, "1372 bytes; larger packets vanish without an ICMP notice, so path MTU discovery cannot work (black hole)"},
	} {
		p := newPingProber(path(c.mtu, c.notice), false, time.Second)
		s, err := searchMTU(context.Background(), 1500, 576, p.round)
		if err != nil || s.best != c.mtu {
			t.Errorf("path %d: search = %+v, %v", c.mtu, s, err)
		}
		if status, reason := mtuVerdict(s, 1500, "eth0", false); status != c.status || reason != c.reason {
			t.Errorf("path %d: verdict = %s %q", c.mtu, status, reason)
		}
	}
	if p := newPingProber(nil, true, time.Second); p.header != 48 {
		t.Errorf("IPv6 header = %d", p.header)
	}
	down := newPingProber(func(int, int, time.Duration) (netx.PingResult, error) {
		return netx.PingResult{}, errors.New("unreachable")
	}, false, time.Second)
	if _, err := down.round(context.Background(), []int{1500}); err == nil {
		t.Error("a send failure was dropped")
	}
}
