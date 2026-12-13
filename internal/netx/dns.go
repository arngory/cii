package netx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	DNSModule  = "dns"
	DNSPurpose = "dns: name lookups via "
)

var dnsRoots *x509.CertPool

type DNSServer struct {
	Name    string
	Addrs   []netip.Addr
	Port    string
	TLSName string
	DoHPath string
}

func preset(name, tlsName string, addrs ...string) DNSServer {
	s := DNSServer{Name: name, Port: "853", TLSName: tlsName}
	for _, a := range addrs {
		s.Addrs = append(s.Addrs, netip.MustParseAddr(a))
	}
	return s
}

var DNSPresets = map[string]DNSServer{
	"quad9":      preset("Quad9", "dns.quad9.net", "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
	"cznic":      preset("CZ.NIC ODVR", "odvr.nic.cz", "193.17.47.1", "185.43.135.1", "2001:148f:ffff::1", "2001:148f:fffe::1"),
	"cloudflare": preset("Cloudflare", "cloudflare-dns.com", "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
	"google":     preset("Google", "dns.google", "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
	"adguard":    preset("AdGuard", "dns.adguard-dns.com", "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"),
}

func DNSPresetNames() []string {
	names := make([]string, 0, len(DNSPresets))
	for n := range DNSPresets {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

const dnsForms = "expected system, one of %s (DNS over TLS; https://NAME for DNS over HTTPS), an address such as 192.0.2.53 or [2001:db8::53]:53, tls://ADDRESS#NAME or https://ADDRESS[/PATH]#NAME"

func ParseDNS(spec string) (*DNSServer, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "system") {
		return nil, nil
	}
	bad := func() error { return fmt.Errorf("--dns %q: "+dnsForms, spec, strings.Join(DNSPresetNames(), ", ")) }
	if p, ok := DNSPresets[strings.ToLower(spec)]; ok {
		return &p, nil
	}
	if rest, ok := strings.CutPrefix(spec, "https://"); ok {
		if p, ok := DNSPresets[strings.ToLower(rest)]; ok {
			p.Port, p.DoHPath = "443", "/dns-query"
			return &p, nil
		}
		target, name, ok := strings.Cut(rest, "#")
		if !ok || name == "" {
			return nil, fmt.Errorf("--dns %q: DNS over HTTPS to an address needs the certificate name: https://ADDRESS[/PATH]#NAME", spec)
		}
		addr, path := target, "/dns-query"
		from := 0
		if strings.HasPrefix(target, "[") {
			from = max(strings.Index(target, "]"), 0)
		}
		if k := strings.Index(target[from:], "/"); k >= 0 {
			addr, path = target[:from+k], target[from+k:]
		}
		a, port, err := parseDNSAddr(addr)
		if err != nil {
			return nil, fmt.Errorf("--dns %q: %w", spec, err)
		}
		if port == "" {
			port = "443"
		}
		return &DNSServer{Name: a.String(), Addrs: []netip.Addr{a}, Port: port, TLSName: name, DoHPath: path}, nil
	}
	s := DNSServer{Port: "53"}
	addr := spec
	if rest, ok := strings.CutPrefix(spec, "tls://"); ok {
		if p, ok := DNSPresets[strings.ToLower(rest)]; ok {
			return &p, nil
		}
		var name string
		addr, name, ok = strings.Cut(rest, "#")
		if !ok || name == "" {
			return nil, fmt.Errorf("--dns %q: DNS over TLS to an address needs the certificate name: tls://ADDRESS#NAME", spec)
		}
		s.Port, s.TLSName = "853", name
	}
	a, port, err := parseDNSAddr(addr)
	if errors.Is(err, errDNSForm) {
		return nil, bad()
	}
	if err != nil {
		return nil, fmt.Errorf("--dns %q: %w", spec, err)
	}
	if port != "" {
		s.Port = port
	}
	s.Addrs, s.Name = []netip.Addr{a}, a.String()
	return &s, nil
}

var errDNSForm = errors.New("not an address")

func parseDNSAddr(addr string) (netip.Addr, string, error) {
	bare := addr
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") && strings.Contains(addr, ":") {
		bare = addr[1 : len(addr)-1]
	}
	var a netip.Addr
	port := ""
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		if ap.Port() == 0 {
			return a, "", errors.New("port 0 is not a port")
		}
		a, port = ap.Addr(), fmt.Sprint(ap.Port())
	} else if p, err := netip.ParseAddr(bare); err == nil && (bare == addr || p.Is6()) {
		a = p
	} else {
		return a, "", errDNSForm
	}
	if a.Zone() != "" {
		return a, "", errors.New("an address with a zone is not supported")
	}
	return a.Unmap(), port, nil
}

func (s *DNSServer) proto() string {
	switch {
	case s.DoHPath != "":
		return "doh"
	case s.TLSName != "":
		return "dot"
	}
	return "dns"
}

func (s *DNSServer) Label() string {
	switch {
	case s.DoHPath != "":
		return s.Name + " over HTTPS"
	case s.TLSName != "":
		return s.Name + " over TLS"
	}
	return s.Name
}

func (s *DNSServer) Public() bool {
	return slices.ContainsFunc(s.Addrs, IsPublic)
}

func (s *DNSServer) Rules() []Rule {
	var out []Rule
	for _, a := range s.Addrs {
		out = append(out, Rule{Module: DNSModule, Pattern: a.String(), Purpose: DNSPurpose + s.Label()})
	}
	return out
}

func (s *DNSServer) ordered() []netip.Addr {
	out := slices.Clone(s.Addrs)
	slices.SortStableFunc(out, func(a, b netip.Addr) int {
		switch {
		case a.Is4() == b.Is4():
			return 0
		case a.Is4():
			return -1
		}
		return 1
	})
	return out
}

func (n *Net) allowResolver(host, proto string) (Rule, error) {
	rule, ok := n.policy.Match(DNSModule, host)
	if !ok {
		n.ledger.Blocked(DNSModule, "not declared", normalizeHost(host), proto)
		return rule, &BlockedError{Module: DNSModule, Host: host}
	}
	n.ledger.Request(DNSModule, rule.Purpose, ledgerHost(rule, host), proto)
	return rule, nil
}

func (n *Net) dnsCandidates() []netip.Addr {
	s, src := n.opts.DNS, n.opts.Source
	var out []netip.Addr
	for _, a := range s.ordered() {
		if !src.IsValid() || src.Is4() == a.Is4() {
			out = append(out, a)
		}
	}
	if last, ok := n.dnsLast.Load().(netip.Addr); ok {
		if k := slices.Index(out, last); k > 0 {
			out = append(append([]netip.Addr{last}, out[:k]...), out[k+1:]...)
		}
	}
	return out
}

func (n *Net) dnsDial(ctx context.Context, network, _ string) (net.Conn, error) {
	s := n.opts.DNS
	if s.DoHPath != "" {
		return &dohConn{n: n, ctx: ctx}, nil
	}
	base := "udp"
	if strings.HasPrefix(network, "tcp") || s.TLSName != "" {
		base = "tcp"
	}
	return n.resolverConn(ctx, base, nil)
}

func (n *Net) resolverConn(ctx context.Context, base string, alpn []string) (net.Conn, error) {
	s := n.opts.DNS
	candidates := n.dnsCandidates()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%s has no address of the source address family", s.Label())
	}
	var errs []error
	src := n.opts.Source
	for i, a := range candidates {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		rule, err := n.allowResolver(a.String(), s.proto())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		try, cancel := ctx, context.CancelFunc(func() {})
		if deadline, ok := ctx.Deadline(); ok && i < len(candidates)-1 {
			try, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		}
		d := net.Dialer{Timeout: n.opts.Timeout, Control: n.control()}
		if src.IsValid() {
			if base == "tcp" {
				d.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
			} else {
				d.LocalAddr = &net.UDPAddr{IP: src.AsSlice()}
			}
		}
		c, err := d.DialContext(try, base, net.JoinHostPort(a.String(), s.Port))
		if err == nil && s.TLSName != "" {
			tc := tls.Client(c, &tls.Config{ServerName: s.TLSName, MinVersion: tls.VersionTLS12, RootCAs: dnsRoots, NextProtos: alpn})
			if err = tc.HandshakeContext(try); err != nil {
				c.Close()
			} else {
				c = tc
			}
		}
		cancel()
		if err != nil {
			n.ledger.Error(DNSModule, rule.Purpose, a.String(), s.proto())
			errs = append(errs, err)
			continue
		}
		n.dnsLast.Store(a)
		return c, nil
	}
	return nil, errors.Join(errs...)
}
