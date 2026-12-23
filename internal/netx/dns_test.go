package netx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/arngory/cii/internal/ledger"
)

func TestParseDNS(t *testing.T) {
	for spec, want := range map[string]string{
		"": "", "system": "", "System": "",
		"quad9": "Quad9 over TLS|9.9.9.9|853|dns.quad9.net", "CZNIC": "CZ.NIC ODVR over TLS|193.17.47.1|853|odvr.nic.cz",
		"192.0.2.53": "192.0.2.53|192.0.2.53|53|", "192.0.2.53:5353": "192.0.2.53|192.0.2.53|5353|",
		"[2001:db8::53]:53": "2001:db8::53|2001:db8::53|53|", "2001:db8::53": "2001:db8::53|2001:db8::53|53|", "[2001:db8::53]": "2001:db8::53|2001:db8::53|53|",
		"tls://192.0.2.53#dns.example":           "192.0.2.53 over TLS|192.0.2.53|853|dns.example",
		"tls://[2001:db8::53]:8853#dns.example":  "2001:db8::53 over TLS|2001:db8::53|8853|dns.example",
		"tls://cznic":                            "CZ.NIC ODVR over TLS|193.17.47.1|853|odvr.nic.cz",
		"https://quad9":                          "Quad9 over HTTPS|9.9.9.9|443|dns.quad9.net",
		"https://CZNIC":                          "CZ.NIC ODVR over HTTPS|193.17.47.1|443|odvr.nic.cz",
		"https://192.0.2.53#dns.example":         "192.0.2.53 over HTTPS|192.0.2.53|443|dns.example",
		"https://192.0.2.53:8443/q#dns.example":  "192.0.2.53 over HTTPS|192.0.2.53|8443|dns.example",
		"https://[2001:db8::53]/doh#dns.example": "2001:db8::53 over HTTPS|2001:db8::53|443|dns.example",
	} {
		s, err := ParseDNS(spec)
		if err != nil {
			t.Errorf("%q: %v", spec, err)
			continue
		}
		got := ""
		if s != nil {
			got = strings.Join([]string{s.Label(), s.Addrs[0].String(), s.Port, s.TLSName}, "|")
		}
		if got != want {
			t.Errorf("%q = %q, want %q", spec, got, want)
		}
	}
	for _, bad := range []string{"dns.example", "tls://192.0.2.53", "tls://dns.example#dns.example", "quad8", "192.0.2.53:x", "fe80::1%eth0",
		"[192.0.2.53]", "2001:db8::53]", "[2001:db8::53", "192.0.2.53:0", "tls://192.0.2.53:0#dns.example", "[2001:db8::53]:0",
		"https://192.0.2.53/dns-query", "https://dns.example/dns-query#dns.example", "https://192.0.2.53:0#x", "https://quad8"} {
		if s, err := ParseDNS(bad); err == nil {
			t.Errorf("%q accepted as %+v", bad, s)
		}
	}
	for name, p := range DNSPresets {
		v4, v6 := 0, 0
		for _, a := range p.Addrs {
			if a.Is4() {
				v4++
			} else {
				v6++
			}
		}
		if v4 == 0 || v6 == 0 || p.TLSName == "" || p.Port != "853" || !p.Public() {
			t.Errorf("preset %s = %+v", name, p)
		}
	}
	quad9 := DNSPresets["quad9"]
	if rules := quad9.Rules(); len(rules) != 4 || rules[0].Module != DNSModule || rules[0].Pattern != "9.9.9.9" || !strings.Contains(rules[0].Purpose, "Quad9 over TLS") {
		t.Errorf("rules = %+v", rules)
	}
	if order := quad9.ordered(); !order[0].Is4() || !order[1].Is4() || order[2].Is4() {
		t.Errorf("IPv4 servers should come first: %v", order)
	}
}

func dnsAnswer(t *testing.T, query []byte, a netip.Addr) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		t.Errorf("bad query: %v", err)
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	if q.Type == dnsmessage.TypeA {
		b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a.As4()})
	}
	msg, _ := b.Finish()
	return msg
}

func serveDNSStream(t *testing.T, ln net.Listener, a netip.Addr, seen chan<- string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			for {
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				seen <- "stream"
				reply := dnsAnswer(t, q, a)
				c.Write(binary.BigEndian.AppendUint16(nil, uint16(len(reply))))
				c.Write(reply)
			}
		}()
	}
}

func TestChosenResolver(t *testing.T) {
	noProxy(t)
	answer := netip.MustParseAddr("127.0.0.1")
	seen := make(chan string, 64)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			seen <- "udp"
			pc.WriteTo(dnsAnswer(t, buf[:n], answer), from)
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Skipf("TCP port of the UDP server is taken: %v", err)
	}
	defer ln.Close()
	go serveDNSStream(t, ln, answer, seen)

	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hello " + r.Host)) }))
	defer web.Close()
	webPort := web.Listener.Addr().(*net.TCPAddr).Port

	server, err := ParseDNS(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	led := ledger.New()
	policy := NewPolicy(append(server.Rules(), Rule{Module: "m", Pattern: "web.cii-test.example", Purpose: "test"})...)
	n := New(Options{Family: IPv4, Timeout: 2 * time.Second, DNS: server}, policy, led)
	addrs, err := n.LookupHost(context.Background(), "m", "web.cii-test.example")
	if err != nil || len(addrs) != 1 || addrs[0] != "127.0.0.1" {
		t.Fatalf("lookup = %v, %v", addrs, err)
	}
	if got := <-seen; got != "udp" {
		t.Errorf("first query went over %s", got)
	}
	resp, err := n.HTTPClient("m").Get("http://web.cii-test.example:" + strconv.Itoa(webPort) + "/")
	if err != nil {
		t.Fatalf("HTTP through the chosen resolver: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasPrefix(string(body), "hello web.cii-test.example") {
		t.Errorf("body = %q", body)
	}
	dnsRequests := 0
	for _, e := range led.Entries() {
		if e.Module == DNSModule && e.Host == "127.0.0.1" {
			dnsRequests += e.Requests
		}
		if e.Blocked > 0 {
			t.Errorf("blocked: %+v", e)
		}
	}
	if dnsRequests < 2 {
		t.Errorf("resolver connections in the ledger = %d: %+v", dnsRequests, led.Entries())
	}

	closed := New(Options{Family: IPv4, Timeout: time.Second, DNS: server}, NewPolicy(Rule{Module: "m", Pattern: "web.cii-test.example"}), ledger.New())
	if _, err := closed.LookupHost(context.Background(), "m", "web.cii-test.example"); err == nil || !strings.Contains(err.Error(), "network policy") {
		t.Errorf("an undeclared resolver was used: %v", err)
	}

	v6src := New(Options{Family: IPv6, Timeout: time.Second, Source: netip.MustParseAddr("::1"), DNS: server}, policy, ledger.New())
	if _, err := v6src.LookupHost(context.Background(), "m", "web.cii-test.example"); err == nil || !strings.Contains(err.Error(), "no address of the source address family") {
		t.Errorf("an IPv4 resolver was used from an IPv6 source address: %v", err)
	}
	bound := New(Options{Family: IPv4, Timeout: time.Second, Source: netip.MustParseAddr("127.0.0.1"), DNS: server}, policy, ledger.New())
	if addrs, err := bound.LookupHost(context.Background(), "m", "web.cii-test.example"); err != nil || len(addrs) != 1 {
		t.Errorf("lookup from a bound IPv4 source = %v, %v", addrs, err)
	}

	proxy, _ := url.Parse("http://127.0.0.1:1")
	behind := New(Options{Family: IPv4, Timeout: time.Second, Proxy: proxy, DNS: server}, policy, ledger.New())
	if _, err := behind.LookupHost(context.Background(), "m", "web.cii-test.example"); err != ErrProxyRaw {
		t.Errorf("a raw lookup behind a proxy = %v", err)
	}

	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "web.cii-test.example")
	envLed := ledger.New()
	env := New(Options{Family: IPv4, Timeout: 2 * time.Second, DNS: server}, policy, envLed)
	if !env.Proxied() {
		t.Fatal("the environment proxy was not noticed")
	}
	resp, err = env.HTTPClient("m").Get("http://web.cii-test.example:" + strconv.Itoa(webPort) + "/")
	if err != nil {
		t.Fatalf("a NO_PROXY host behind an environment proxy: %v", err)
	}
	resp.Body.Close()
	used := false
	for _, e := range envLed.Entries() {
		used = used || e.Module == DNSModule && e.Requests > 0
	}
	if !used {
		t.Errorf("a direct connection behind an environment proxy skipped the chosen resolver: %+v", envLed.Entries())
	}
	if sys := New(Options{}, policy, ledger.New()); sys.resolver != net.DefaultResolver {
		t.Error("without --dns the system resolver must be used")
	}
}

func TestChosenResolverOverTLS(t *testing.T) {
	noProxy(t)
	cert, pool := testDNSCert(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan string, 16)
	go serveDNSStream(t, ln, netip.MustParseAddr("192.0.2.77"), seen)
	server, err := ParseDNS("tls://" + ln.Addr().String() + "#dns.cii-test.example")
	if err != nil {
		t.Fatal(err)
	}
	policy := NewPolicy(append(server.Rules(), Rule{Module: "m", Pattern: "name.cii-test.example"})...)
	n := New(Options{Family: IPv4, Timeout: 2 * time.Second, DNS: server}, policy, ledger.New())
	n.dnsRoots = pool
	if addrs, err := n.LookupHost(context.Background(), "m", "name.cii-test.example"); err != nil || len(addrs) != 1 || addrs[0] != "192.0.2.77" {
		t.Fatalf("lookup over TLS = %v, %v", addrs, err)
	}
	led := ledger.New()
	n = New(Options{Family: IPv4, Timeout: time.Second, DNS: server}, policy, led)
	n.dnsRoots = x509.NewCertPool()
	if _, err := n.LookupHost(context.Background(), "m", "name.cii-test.example"); err == nil {
		t.Error("an untrusted resolver certificate was accepted")
	}
	failed := false
	for _, e := range led.Entries() {
		failed = failed || e.Module == DNSModule && e.Errors > 0
	}
	if !failed {
		t.Errorf("the failed TLS handshake is not in the ledger: %+v", led.Entries())
	}
}

func noProxy(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, "")
	}
}

func TestLookupsMergeAllowedAddresses(t *testing.T) {
	noProxy(t)
	n := New(Options{Family: IPv4}, NewPolicy(Rule{Module: "m", Pattern: "localhost"}), ledger.New())
	n.remember("m", "rotating.example", []string{"192.0.2.1"})
	n.remember("m", "rotating.example", []string{"192.0.2.2", "192.0.2.1"})
	for _, a := range []string{"192.0.2.1", "192.0.2.2"} {
		if err := n.addrOf("m", "rotating.example", netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s was forgotten after a second answer: %v", a, err)
		}
	}
	if _, err := n.LookupHostSystem(context.Background(), "m", "localhost"); err != nil {
		t.Skipf("no system resolver for localhost: %v", err)
	}
	if _, ok := n.resolved.Load(resolvedKey("m", "localhost")); ok {
		t.Error("a system-resolver answer became a connectable address")
	}
	if _, err := n.LookupHost(context.Background(), "m", "localhost"); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.resolved.Load(resolvedKey("m", "localhost")); !ok {
		t.Error("an answer of the checks' resolver was not remembered")
	}
}

func testDNSCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dns.cii-test.example"}, DNSNames: []string{"dns.cii-test.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func TestResolverFailsOverWithinOneAttempt(t *testing.T) {
	noProxy(t)
	cert, pool := testDNSCert(t)
	good, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	port := strconv.Itoa(good.Addr().(*net.TCPAddr).Port)
	dead, err := net.Listen("tcp4", "127.0.0.2:"+port)
	if err != nil {
		t.Skipf("127.0.0.2 is not usable here: %v", err)
	}
	defer dead.Close()
	go func() {
		for {
			c, err := dead.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	go serveDNSStream(t, good, netip.MustParseAddr("192.0.2.77"), make(chan string, 16))
	server := &DNSServer{Name: "pair", Port: port, TLSName: "dns.cii-test.example",
		Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}}
	led := ledger.New()
	n := New(Options{Family: IPv4, Timeout: 10 * time.Second, DNS: server}, NewPolicy(server.Rules()...), led)
	n.dnsRoots = pool

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	began := time.Now()
	c, err := n.dnsDial(ctx, "udp", "")
	if err != nil {
		t.Fatalf("no failover within one attempt: %v", err)
	}
	c.Close()
	if took := time.Since(began); took > 900*time.Millisecond {
		t.Errorf("failover took %s", took)
	}
	if last, _ := n.dnsLast.Load().(netip.Addr); last != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("last working address = %v", last)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if c, err := n.dnsDial(ctx2, "udp", ""); err != nil {
		t.Fatalf("second dial: %v", err)
	} else {
		c.Close()
	}
	requests := map[string]int{}
	for _, e := range led.Entries() {
		requests[e.Host] += e.Requests
	}
	if requests["127.0.0.2"] != 1 || requests["127.0.0.1"] != 2 {
		t.Errorf("the dead address should be tried once, the working one first afterwards: %v", requests)
	}

	gone, stop := context.WithCancel(context.Background())
	stop()
	before := len(led.Entries())
	if _, err := n.dnsDial(gone, "udp", ""); err == nil {
		t.Error("an expired attempt dialled")
	}
	after := 0
	for _, e := range led.Entries() {
		after += e.Requests
	}
	if after != 3 || len(led.Entries()) != before {
		t.Errorf("an expired attempt was written to the ledger: %+v", led.Entries())
	}
}

func TestDoHFailoverIsRecordedAndHidesThePath(t *testing.T) {
	noProxy(t)
	cert, pool := testDNSCert(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohMessage)
		w.Write(dnsAnswer(t, query, netip.MustParseAddr("192.0.2.77")))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	server := &DNSServer{Name: "test", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")},
		Port: strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port), TLSName: "dns.cii-test.example", DoHPath: "/secret-account"}
	led := ledger.New()
	policy := NewPolicy(append(server.Rules(), Rule{Module: "m", Pattern: "name.cii-test.example"})...)
	n := New(Options{Family: IPv4, Timeout: 2 * time.Second, DNS: server}, policy, led)
	n.dnsRoots = pool
	if _, err := n.LookupHost(context.Background(), "m", "name.cii-test.example"); err != nil {
		t.Fatal(err)
	}
	requests, failed := map[string]int{}, map[string]int{}
	for _, e := range led.Entries() {
		if e.Module == DNSModule {
			requests[e.Host] += e.Requests
			failed[e.Host] += e.Errors
		}
	}
	if requests["127.0.0.1"] == 0 || failed["127.0.0.1"] != 0 || requests["127.0.0.2"] == 0 || failed["127.0.0.2"] == 0 {
		t.Errorf("failover in the ledger: %+v", led.Entries())
	}
	server.Addrs = server.Addrs[:1]
	n = New(Options{Family: IPv4, Timeout: time.Second, DNS: server}, policy, ledger.New())
	n.dnsRoots = pool
	if _, err := n.LookupHost(context.Background(), "m", "name.cii-test.example"); err == nil || strings.Contains(err.Error(), "secret-account") {
		t.Errorf("the DoH path leaked or the lookup passed: %v", err)
	}
}

func TestDoHLeavesAStalledServerInTime(t *testing.T) {
	noProxy(t)
	cert, pool := testDNSCert(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", dohMessage)
		w.Write(dnsAnswer(t, query, netip.MustParseAddr("192.0.2.77")))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	port := strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port)
	dead, err := net.Listen("tcp4", "127.0.0.2:"+port)
	if err != nil {
		t.Skipf("127.0.0.2 is not usable here: %v", err)
	}
	defer dead.Close()
	server := &DNSServer{Name: "pair", Port: port, TLSName: "dns.cii-test.example", DoHPath: "/dns-query",
		Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}}
	led := ledger.New()
	n := New(Options{Family: IPv4, Timeout: 10 * time.Second, DNS: server}, NewPolicy(server.Rules()...), led)
	n.dnsRoots = pool
	query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true}, Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("name.cii-test.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if _, err := n.dohExchange(ctx, query); err != nil {
			t.Errorf("no failover within one attempt: %v", err)
		}
		cancel()
	}
	got := map[string][2]int{}
	for _, e := range led.Entries() {
		got[e.Host] = [2]int{e.Requests, e.Errors}
	}
	if got["127.0.0.2"] != [2]int{1, 1} || got["127.0.0.1"] != [2]int{2, 0} {
		t.Errorf("ledger = %v, want one failed attempt and two queries", got)
	}
}

func TestDoHPaths(t *testing.T) {
	for spec, want := range map[string]string{"https://quad9": "/dns-query", "https://192.0.2.53#x": "/dns-query",
		"https://192.0.2.53/q#x": "/q", "https://[2001:db8::53]:8443/a/b#x": "/a/b", "quad9": "", "tls://quad9": ""} {
		s, err := ParseDNS(spec)
		if err != nil || s.DoHPath != want {
			t.Errorf("%q = %+v, %v; want path %q", spec, s, err, want)
		}
	}
	if s, _ := ParseDNS("https://quad9"); DNSPresets["quad9"].DoHPath != "" || s.proto() != "doh" {
		t.Error("choosing DNS over HTTPS changed the preset itself")
	}
}

func TestChosenResolverOverHTTPS(t *testing.T) {
	noProxy(t)
	cert, pool := testDNSCert(t)
	var mu sync.Mutex
	var protos, types []string
	peers := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		mu.Lock()
		protos = append(protos, r.Proto)
		peers[r.RemoteAddr] = true
		types = append(types, r.Method+" "+r.URL.Path+" "+r.Header.Get("Content-Type")+" "+r.Host)
		mu.Unlock()
		w.Header().Set("Content-Type", dohMessage)
		w.Write(dnsAnswer(t, query, netip.MustParseAddr("192.0.2.77")))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	port := strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port)
	server, err := ParseDNS("https://127.0.0.1:" + port + "/dns-query#dns.cii-test.example")
	if err != nil {
		t.Fatal(err)
	}
	led := ledger.New()
	policy := NewPolicy(append(server.Rules(), Rule{Module: "m", Pattern: "name.cii-test.example"}, Rule{Module: "m", Pattern: "other.cii-test.example"})...)
	n := New(Options{Family: IPv4, Timeout: 2 * time.Second, DNS: server}, policy, led)
	n.dnsRoots = pool
	for _, name := range []string{"name.cii-test.example", "other.cii-test.example"} {
		if addrs, err := n.LookupHost(context.Background(), "m", name); err != nil || len(addrs) != 1 || addrs[0] != "192.0.2.77" {
			t.Fatalf("lookup of %s over HTTPS = %v, %v", name, addrs, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(protos) < 2 || protos[0] != "HTTP/2.0" {
		t.Errorf("DNS over HTTPS did not use HTTP/2: %v", protos)
	}
	if types[0] != "POST /dns-query "+dohMessage+" dns.cii-test.example:"+port {
		t.Errorf("request = %q", types[0])
	}
	recorded := 0
	for _, e := range led.Entries() {
		if e.Module == DNSModule && e.Proto == "doh" {
			recorded += e.Requests
		}
	}
	if recorded != len(protos) || len(peers) >= len(protos) {
		t.Errorf("%d queries over %d HTTPS connections, %d in the ledger: each query is recorded, connections are reused: %+v", len(protos), len(peers), recorded, led.Entries())
	}

	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "nope", http.StatusForbidden) })
	if _, err := n.LookupHost(context.Background(), "m", "name.cii-test.example"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Error("an HTTP error from the DoH server was taken as an answer")
	}
	elsewhere := make(chan struct{}, 1)
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		select {
		case elsewhere <- struct{}{}:
		default:
		}
	}))
	defer other.Close()
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/dns-query", http.StatusTemporaryRedirect)
	})
	if _, err := n.LookupHost(context.Background(), "m", "other.cii-test.example"); err == nil || len(elsewhere) > 0 {
		t.Errorf("a redirect from the DoH server was followed: %v", err)
	}
}

func TestDoHURL(t *testing.T) {
	for spec, want := range map[string]string{
		"https://quad9":                              "https://dns.quad9.net/dns-query",
		"https://[2001:db8::53]#2001:db8::53":        "https://[2001:db8::53]/dns-query",
		"https://[2001:db8::53]:8443/q#2001:db8::53": "https://[2001:db8::53]:8443/q",
		"https://192.0.2.53#dns.example":             "https://dns.example/dns-query",
	} {
		s, err := ParseDNS(spec)
		if err != nil {
			t.Errorf("%s: %v", spec, err)
			continue
		}
		req, err := http.NewRequest(http.MethodPost, s.dohURL(), nil)
		if err != nil || req.URL.String() != want {
			t.Errorf("%s: %s, %v; want %s", spec, s.dohURL(), err, want)
		}
	}
}
