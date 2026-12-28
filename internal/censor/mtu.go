package censor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/arngory/cii/internal/netx"
	"github.com/arngory/cii/internal/probe"
)

var (
	mtuTargets = map[netx.Family]string{netx.IPv4: "1.1.1.1", netx.IPv6: "2606:4700:4700::1111"}
	mtuSizes   = []int{1500, 1492, 1480, 1460, 1440, 1420, 1400, 1380, 1360, 1340, 1320, 1300, 1280, 1200, 1100, 1000, 800, 576}
)

const (
	mtuFull        = 1500
	mtuRounds      = 6
	mtuPerRound    = 8
	mtuCopies      = 2
	mtuGap         = 2 * time.Millisecond
	mtuWaitCeiling = 2 * time.Second
	mtuWaitFloor   = 300 * time.Millisecond
	mtuTTL         = 64
)

type mtuRound struct {
	answered  map[int]bool
	local     map[int]bool
	sent      map[int]bool
	noticed   bool
	noticeMTU int
}

type mtuSearch struct {
	best, ceiling int
	silent        bool
	noticed       bool
	noticeMTU     int
}

func mtuStart(top, floor int) []int {
	sizes := []int{top}
	for _, s := range mtuSizes {
		if s < top && s >= floor {
			sizes = append(sizes, s)
		}
	}
	return sizes
}

func mtuBetween(lo, hi, k int) []int {
	var out []int
	if hi-lo-1 <= k {
		for s := hi - 1; s > lo; s-- {
			out = append(out, s)
		}
		return out
	}
	for j := k; j >= 1; j-- {
		if s := lo + (hi-lo)*j/(k+1); len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func searchMTU(ctx context.Context, top, floor int, round func(context.Context, []int) (mtuRound, error)) (mtuSearch, error) {
	s := mtuSearch{ceiling: top + 1}
	answered, local, out, retried := map[int]bool{}, map[int]bool{}, map[int]bool{}, map[int]bool{}
	sizes := mtuStart(top, floor)
	for range mtuRounds {
		if len(sizes) == 0 || ctx.Err() != nil {
			break
		}
		got, err := round(ctx, sizes)
		if err != nil {
			return s, err
		}
		maps.Copy(answered, got.answered)
		for _, size := range sizes {
			switch {
			case got.local[size]:
				local[size] = true
			case got.sent[size]:
				out[size] = true
			}
		}
		if got.noticed {
			s.noticed = true
			if got.noticeMTU > 0 && (s.noticeMTU == 0 || got.noticeMTU < s.noticeMTU) {
				s.noticeMTU = got.noticeMTU
			}
		}
		for size := range answered {
			s.best = max(s.best, size)
		}
		if s.best == 0 {
			break
		}
		s.ceiling = top + 1
		for _, failed := range []map[int]bool{local, out} {
			for size := range failed {
				if size > s.best && !answered[size] {
					s.ceiling = min(s.ceiling, size)
				}
			}
		}
		sizes = mtuBetween(s.best, s.ceiling, mtuPerRound)
		if len(sizes) == 0 && s.ceiling <= top && !local[s.ceiling] && !retried[s.ceiling] {
			sizes, retried[s.ceiling] = []int{s.ceiling}, true
		}
	}
	for size := range out {
		if size > s.best && !answered[size] {
			s.silent = true
		}
	}
	return s, nil
}

func mtuSize(s mtuSearch) string {
	if s.ceiling-s.best > 1 {
		return fmt.Sprintf("%d to %d bytes", s.best, s.ceiling-1)
	}
	return fmt.Sprintf("%d bytes", s.best)
}

func mtuVerdict(s mtuSearch, top int, iface string, datagram bool) (probe.Status, string) {
	size := mtuSize(s)
	switch {
	case s.best >= mtuFull:
		return probe.Yes, fmt.Sprintf("%d bytes: full-size packets get through", s.best)
	case s.best >= top && iface != "":
		return probe.Yes, size + ", the MTU of " + iface + " itself"
	case s.best >= top || !s.silent:
		return probe.Yes, size + ", as much as this host sends"
	case s.noticed && s.noticeMTU > 0:
		return probe.Yes, fmt.Sprintf("%s; larger packets get an ICMP \"too big\" notice (MTU %d), so path MTU discovery works", size, s.noticeMTU)
	case s.noticed:
		return probe.Yes, size + "; larger packets get an ICMP \"too big\" notice, so path MTU discovery works"
	case datagram:
		return probe.Yes, size + "; larger packets do not get through"
	}
	return probe.Partial, size + "; larger packets vanish without an ICMP notice, so path MTU discovery cannot work (black hole)"
}

func (r *runner) pathMTU(ctx context.Context) probe.Result {
	res := probe.Result{Group: Transport, Service: "Path MTU", Status: probe.Unknown}
	if !netx.CanDontFragment() && !netx.HasPingAPI {
		res.Reason = "not supported on this system"
		return res
	}
	v6 := r.n.Options().Family == netx.IPv6
	host := mtuTargets[netx.IPv4]
	floor := 576
	if v6 {
		host, floor = mtuTargets[netx.IPv6], 1280
	}
	dst := netip.MustParseAddr(host)
	wait := min(r.n.Options().Timeout, mtuWaitCeiling)
	if netx.HasPingAPI {
		if v6 {
			res.Reason = "not measured over IPv6 here: the system fragments the probes itself"
			return res
		}
		pinger, err := r.n.Pinger(Module, host, dst)
		if err != nil {
			res.Status, res.Reason = errStatus(err), describe(err)
			return res
		}
		return r.searchPath(ctx, res, floor, newPingProber(pinger.Ping, wait).round, false, host)
	}
	conn, err := r.n.ListenEcho(Module, v6)
	if err != nil {
		res.Reason = describe(err)
		if errors.Is(err, os.ErrPermission) {
			res.Reason = "needs ICMP: run as root or with CAP_NET_RAW, or allow ping sockets (net.ipv4.ping_group_range)"
		}
		return res
	}
	p := newEchoProber(conn, dst, v6, wait)
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.listen()
	}()
	defer func() {
		conn.Close()
		<-done
	}()
	if err := conn.Allow(host, dst); err != nil {
		res.Status, res.Reason = errStatus(err), describe(err)
		return res
	}
	if err := conn.DontFragment(); err != nil {
		res.Reason = describe(err)
		if errors.Is(err, os.ErrPermission) {
			res.Reason = "needs root: the system does not let ordinary users forbid fragmentation here"
		}
		return res
	}
	return r.searchPath(ctx, res, floor, p.round, p.datagram, host)
}

func (r *runner) searchPath(ctx context.Context, res probe.Result, floor int, round func(context.Context, []int) (mtuRound, error), datagram bool, host string) probe.Result {
	top, iface := r.egressMTU()
	s, err := searchMTU(ctx, top, min(floor, top), round)
	switch {
	case err != nil:
		res.Reason = "send: " + describe(err)
	case ctx.Err() != nil:
		res.Reason = "interrupted during the search"
	case s.best == 0:
		res.Reason = "no echo reply: ICMP echo is filtered on the way"
	default:
		res.Status, res.Reason = mtuVerdict(s, top, iface, datagram)
		res.Detail = mtuSize(s) + " to " + host
	}
	return res
}

func (r *runner) egressMTU() (int, string) {
	var ifc net.Interface
	ok := false
	o := r.n.Options()
	switch {
	case r.n.BoundDevice() != "":
		if p, err := net.InterfaceByName(r.n.BoundDevice()); err == nil {
			ifc, ok = *p, true
		}
	case o.Source.IsValid():
		ifc, ok = netx.InterfaceOf(o.Source)
	default:
		ifc, _, ok = netx.RouteInterface(o.Family)
	}
	if !ok || ifc.MTU <= 0 {
		return mtuFull, ""
	}
	return min(ifc.MTU, mtuFull), ifc.Name
}

type pingProber struct {
	ping     func(payload, ttl int, wait time.Duration) (netx.PingResult, error)
	limit    time.Duration
	rtt      time.Duration
	answered map[int]bool
	noticed  bool
}

func newPingProber(ping func(int, int, time.Duration) (netx.PingResult, error), wait time.Duration) *pingProber {
	return &pingProber{ping: ping, limit: wait, answered: map[int]bool{}}
}

func (p *pingProber) round(ctx context.Context, sizes []int) (mtuRound, error) {
	wait := mtuPatience(p.rtt, p.limit)
	sent := map[int]bool{}
	var sendErr error
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range mtuCopies {
		for _, size := range sizes {
			if ctx.Err() != nil {
				break
			}
			wg.Go(func() {
				got, err := p.ping(size-ipv4.HeaderLen-8, mtuTTL, wait)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if sendErr == nil {
						sendErr = err
					}
					return
				}
				sent[size] = true
				p.noticed = p.noticed || got.TooBig
				if got.Answered {
					p.answered[size] = true
					p.rtt = max(p.rtt, got.RTT)
				}
			})
			time.Sleep(mtuGap)
		}
	}
	wg.Wait()
	if len(sent) == 0 && sendErr != nil {
		return mtuRound{}, sendErr
	}
	return mtuRound{answered: maps.Clone(p.answered), sent: sent, noticed: p.noticed}, nil
}

func mtuPatience(rtt, limit time.Duration) time.Duration {
	if rtt == 0 {
		return limit
	}
	return min(limit, max(mtuWaitFloor, 4*rtt))
}

type echoProber struct {
	conn      *netx.ICMPConn
	dst       netip.Addr
	v6        bool
	datagram  bool
	id        int
	token     [8]byte
	limit     time.Duration
	wake      chan struct{}
	mu        sync.Mutex
	next      int
	sizeOf    map[int]int
	sentAt    map[int]time.Time
	answered  map[int]bool
	rtt       time.Duration
	noticed   bool
	noticeMTU int
}

func newEchoProber(conn *netx.ICMPConn, dst netip.Addr, v6 bool, wait time.Duration) *echoProber {
	p := &echoProber{conn: conn, dst: dst, v6: v6, datagram: conn.Datagram(), limit: wait, wake: make(chan struct{}, 1),
		sizeOf: map[int]int{}, sentAt: map[int]time.Time{}, answered: map[int]bool{}}
	var id [2]byte
	rand.Read(id[:])
	rand.Read(p.token[:])
	p.id = int(binary.BigEndian.Uint16(id[:]))
	return p
}

func (p *echoProber) packet(size, seq int) []byte {
	hdr, typ := 20, icmp.Type(ipv4.ICMPTypeEcho)
	if p.v6 {
		hdr, typ = 40, ipv6.ICMPTypeEchoRequest
	}
	data := make([]byte, max(size-hdr-8, len(p.token)))
	copy(data, p.token[:])
	b, _ := (&icmp.Message{Type: typ, Body: &icmp.Echo{ID: p.id, Seq: seq, Data: data}}).Marshal(nil)
	return b
}

func (p *echoProber) listen() {
	buf := make([]byte, 4096)
	for {
		k, from, err := p.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		p.handle(buf[:k], from, time.Now())
	}
}

func (p *echoProber) handle(b []byte, from net.Addr, at time.Time) {
	proto, reply := 1, icmp.Type(ipv4.ICMPTypeEchoReply)
	if p.v6 {
		proto, reply = 58, ipv6.ICMPTypeEchoReply
	}
	msg, err := icmp.ParseMessage(proto, b)
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch body := msg.Body.(type) {
	case *icmp.Echo:
		ip, _ := from.(*net.IPAddr)
		if ip == nil || msg.Type != reply {
			return
		}
		peer, _ := netip.AddrFromSlice(ip.IP)
		size, known := p.sizeOf[body.Seq]
		if peer.Unmap() != p.dst || !known || !bytes.HasPrefix(body.Data, p.token[:]) || !p.datagram && body.ID != p.id {
			return
		}
		p.answered[size] = true
		p.rtt = max(p.rtt, at.Sub(p.sentAt[body.Seq]))
	case *icmp.DstUnreach:
		if p.v6 || msg.Code != 4 || len(b) < 8 || !p.ours(body.Data) {
			return
		}
		p.notice(int(binary.BigEndian.Uint16(b[6:8])))
	case *icmp.PacketTooBig:
		if !p.v6 || !p.ours(body.Data) {
			return
		}
		p.notice(body.MTU)
	default:
		return
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *echoProber) ours(inner []byte) bool {
	id, seq, ok := netx.EchoInner(inner, p.v6)
	_, known := p.sizeOf[seq]
	return ok && id == p.id && known
}

func (p *echoProber) notice(mtu int) {
	p.noticed = true
	if mtu > 0 && (p.noticeMTU == 0 || mtu < p.noticeMTU) {
		p.noticeMTU = mtu
	}
}

func (p *echoProber) settled(sizes []int, local map[int]bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range sizes {
		if !local[s] && !p.answered[s] {
			return false
		}
	}
	return true
}

func (p *echoProber) patience() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return mtuPatience(p.rtt, p.limit)
}

func (p *echoProber) round(ctx context.Context, sizes []int) (mtuRound, error) {
	local, sent := map[int]bool{}, map[int]bool{}
	var sendErr error
	for range mtuCopies {
		for _, size := range sizes {
			if local[size] || ctx.Err() != nil {
				continue
			}
			p.mu.Lock()
			p.next++
			seq := p.next & 0xffff
			p.sizeOf[seq], p.sentAt[seq] = size, time.Now()
			p.mu.Unlock()
			switch err := p.conn.WriteTo(p.packet(size, seq), p.dst, mtuTTL); {
			case netx.IsTooBig(err):
				local[size] = true
			case err != nil:
				if sendErr == nil {
					sendErr = err
				}
			default:
				sent[size] = true
			}
			time.Sleep(mtuGap)
		}
	}
	if len(sent) == 0 && sendErr != nil {
		return mtuRound{}, sendErr
	}
	last := time.Now()
	for ctx.Err() == nil && !p.settled(sizes, local) {
		left := time.Until(last.Add(p.patience()))
		if left <= 0 {
			break
		}
		timer := time.NewTimer(left)
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-p.wake:
		}
		timer.Stop()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return mtuRound{answered: maps.Clone(p.answered), local: local, sent: sent, noticed: p.noticed, noticeMTU: p.noticeMTU}, nil
}
