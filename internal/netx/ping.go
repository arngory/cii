package netx

import (
	"net/netip"
	"time"
)

type Pinger struct {
	src, dst netip.Addr
}

type PingResult struct {
	Answered bool
	TooBig   bool
	RTT      time.Duration
}

func (n *Net) Pinger(module, host string, ip netip.Addr) (*Pinger, error) {
	ip = ip.Unmap()
	if !ip.Is4() {
		return nil, ErrNoDontFragment
	}
	if _, err := n.allowAddr(module, host, ip, "icmp"); err != nil {
		return nil, err
	}
	p := &Pinger{dst: ip}
	if s := n.opts.Source; s.IsValid() && s.Is4() {
		p.src = s
	}
	return p, nil
}
