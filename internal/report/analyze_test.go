package report

import (
	"fmt"
	"github.com/arngory/cii/internal/ipdetect"
	"github.com/arngory/cii/internal/netx"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/cii/internal/censor"
	"github.com/arngory/cii/internal/probe"
	"github.com/arngory/cii/internal/region"
	"github.com/arngory/cii/internal/risk"
	"github.com/arngory/cii/internal/route"
	"github.com/arngory/cii/internal/services"
)

func analysed(t *testing.T, r *Report, lang string) string {
	t.Helper()
	var b strings.Builder
	for _, f := range Analyze(r, lang) {
		b.WriteString(f.Level + " | " + f.Title + " | " + f.Detail + "\n")
	}
	return b.String()
}

func TestAnalyzeFindings(t *testing.T) {
	r := New("online")
	h := &Host{Address: "203.0.113.7"}
	h.SetServices([]probe.Result{
		{Group: services.Streaming, Service: "Disney+", Status: probe.No},
		{Group: services.AI, Service: "ChatGPT app", Status: probe.IPBlock},
		{Group: risk.DNSBL, Service: "zen.spamhaus.org", Status: probe.Unknown, Reason: "refused: query via public/open resolver"},
		{Group: risk.DNSBL, Service: "bl.spamcop.net", Status: probe.No},
		{Group: risk.Mail, Service: "Outbound SMTP (25)", Status: probe.No, Detail: "connection timed out, port 25 likely filtered (mx.example)"},
		{Group: risk.Reputation, Service: "proxycheck.io", Status: probe.No, Facts: demoFacts("hosting", "", 80, 3, map[probe.Flag]bool{probe.VPN: true, probe.Hosting: true})},
	})
	h.SetRegion(region.Summarize([]probe.Result{
		{Group: region.GeoIP, Service: "a", Status: probe.OK, Country: "DE"},
		{Group: region.GeoIP, Service: "b", Status: probe.OK, Country: "DE"},
		{Group: region.GeoIP, Service: "c", Status: probe.OK, Country: "DE"},
		{Group: region.Platform, Service: "Google", Status: probe.OK, Country: "DE"},
		{Group: region.Platform, Service: "Apple", Status: probe.OK, Country: "DE"},
		{Group: region.Platform, Service: "ChatGPT", Status: probe.OK, Country: "PL"},
		{Group: region.CDN, Service: "Cloudflare", Status: probe.OK, Country: "PL", IATA: "WAW"},
		{Group: region.Registry, Service: "RDAP (RIR)", Status: probe.OK, Country: "US"},
	}))
	r.IPv4 = h
	r.IPv6 = &Host{Error: "the resolver returns no AAAA records for any echo service: IPv6 is off or filtered on this network"}
	r.SetCensor([]probe.Result{
		{Group: censor.DNS, Service: "Port 53 interception (OpenDNS)", Status: probe.No, Detail: "I am not an OpenDNS resolver."},
		{Group: censor.DNS, Service: "Example 192.0.2.53 spoofing", Status: probe.Yes},
		{Group: censor.DNS, Service: "Example 192.0.2.53 DoH", Status: probe.No},
		{Group: censor.DPI, Service: "blocked.example HTTP", Status: probe.No},
		{Group: censor.DPI, Service: "blocked.example HTTPS", Status: probe.No},
		{Group: censor.Geoblock, Service: "geo.example HTTPS", Status: probe.No},
		{Group: censor.Telegram, Service: "DC2", Status: probe.No},
		{Group: censor.Telegram, Service: "DC4", Status: probe.Yes},
		{Group: censor.Portal, Service: "Google", Status: probe.No, Reason: "redirected (HTTP 302): captive portal or filter page"},
		{Group: censor.Portal, Service: "Ubuntu", Status: probe.No, Reason: "timeout"},
		{Group: censor.Local, Service: "Default route", Status: probe.Partial},
	})
	r.Route = &route.Report{Method: "icmp", Paths: []route.Path{
		{Target: route.Target{Name: "X"}, Verdict: route.Detour}, {Target: route.Target{Name: "Quad9"}, Verdict: route.Unreachable},
	}}
	out := analysed(t, r, "en")
	for _, want := range []string{
		"alert | Port 53 DNS is intercepted on the path | OpenDNS: I am not an OpenDNS resolver.. Answers match the reference",
		"alert | Listed in 1 DNSBL: bl.spamcop.net",
		"alert | Plain HTTP or TLS is altered on the path | Google: redirected (HTTP 302): captive portal or filter page\n",
		"warn | Connectivity check endpoints did not answer: 1 | Ubuntu: timeout",
		"warn | Address is classed as hosting (proxycheck.io)",
		"warn | VPN flagged by 1 of 1 sources: proxycheck.io",
		"warn | High risk score: proxycheck.io 80",
		"warn | Registration country US differs",
		"info | ChatGPT reports PL, the country of its CDN edge (Cloudflare WAW)",
		"info | Not available from here: Disney+",
		"warn | Refuse this address or network, not the country: ChatGPT app",
		"info | Spamhaus was not checked",
		"info | Outbound port 25 is closed",
		"info | No IPv6: the resolver returns no AAAA records",
		"warn | Encrypted DNS is blocked: Example 192.0.2.53 DoH",
		"warn | Blocked on the path (DPI): blocked.example |",
		"info | Refuse this country or network: geo.example",
		"warn | Telegram data centres unreachable: 1 of 2 | DC2",
		"warn | Traffic leaves through a tunnel",
		"warn | Detours: X",
		"warn | Unreachable: Quad9",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "Nothing unusual") || strings.Index(out, "alert") > strings.Index(out, "warn") {
		t.Errorf("order or summary wrong:\n%s", out)
	}
	for _, detail := range []string{"554 5.7.1 Client host blocked", "554", "", "connected to mx.example, closed without banner"} {
		h.Services[4].Detail = detail
		if refused := analysed(t, r, "en"); strings.Contains(refused, "port 25 is closed") || !strings.Contains(refused, "warn | Port 25 is open, but the mail server did not accept this address | "+detail) {
			t.Errorf("detail %q: an open port was reported as closed:\n%s", detail, refused)
		}
	}
	r.Censor = r.Censor[:1]
	if alone := analysed(t, r, "en"); strings.Contains(alone, "transparent forwarder") || !strings.Contains(alone, "| OpenDNS: I am not an OpenDNS resolver.\n") {
		t.Errorf("forwarder claimed without a clean spoofing check:\n%s", alone)
	}
	ru := analysed(t, r, "ru")
	if !strings.Contains(ru, "DNS на 53-м порту перехватывается по пути") || strings.Contains(ru, "%!") {
		t.Errorf("russian output:\n%s", ru)
	}
	for k, v := range analysisRU {
		if strings.Count(k, "%") != strings.Count(v, "%") {
			t.Errorf("translation of %q has different placeholders: %q", k, v)
		}
	}
	if clean := analysed(t, Demo("lookup"), "en"); !strings.HasPrefix(clean, "info | Nothing unusual found") {
		t.Errorf("clean report:\n%s", clean)
	}
}

func TestStats(t *testing.T) {
	mk := func(status probe.Status) *Report {
		r := New("online")
		h := &Host{Address: "203.0.113.7"}
		h.SetServices([]probe.Result{
			{Group: services.AI, Service: "Flaky API", Status: status},
			{Group: services.AI, Service: "Dead API", Status: probe.Failed},
			{Group: services.AI, Service: "Fine API", Status: probe.No},
		})
		r.IPv4 = h
		return r
	}
	dual := mk(probe.Yes)
	dual.IPv6 = &Host{Address: "2001:db8::7", Services: []probe.Result{{Group: services.AI, Service: "Fine API", Status: probe.Failed}}}
	if st := Stats([]*Report{dual}); !slices.ContainsFunc(st, func(s CheckStat) bool { return s.Service == "Fine API" && s.Failed == 1 }) {
		t.Errorf("a check failing only on IPv6 is hidden: %+v", st)
	}
	st := Stats([]*Report{mk(probe.Yes), mk(probe.Unknown), mk(probe.Yes)})
	if len(st) != 2 || st[0].Service != "Dead API" || st[0].Answered != 0 || st[0].Failed != 3 || st[1].Service != "Flaky API" || st[1].Answered != 2 || st[1].Unknown != 1 {
		t.Errorf("stats = %+v", st)
	}
	if empty := Stats([]*Report{New("bench")}); empty == nil || len(empty) != 0 {
		t.Errorf("stats without checks = %#v, want an empty non-nil slice", empty)
	}
	var b strings.Builder
	WriteStats(&b, false, "en", 3, st)
	if !strings.Contains(b.String(), "Dead API") || !strings.Contains(b.String(), "0/3") || !strings.Contains(b.String(), "2/3") {
		t.Errorf("stats output:\n%s", b.String())
	}
}

func TestCompare(t *testing.T) {
	a, b := Demo("online"), Demo("online")
	b.IPv4.Address = "198.51.100.9"
	b.IPv4.Services[0].Status = probe.No
	c, err := Compare([]*Report{a, b}, []string{"home", "vps"})
	if err != nil || len(c.Exits) != 2 || c.Exits[0].Query != "A" || c.Exits[1].Query != "B" || !strings.HasPrefix(c.Exits[1].Via, "vps · ") {
		t.Fatalf("Compare = %+v, %v", c, err)
	}
	if a.IPv4.Query != "" || a.IPv4.Via != "" {
		t.Error("Compare modified a source report")
	}
	screen := strings.Join(c.Screen(Style{Unicode: true, Width: 150}, "", nil), "\n")
	for _, want := range []string{"IP quality · A", "IP quality · B", "marks: A B", "✓✗ Netflix"} {
		if !strings.Contains(screen, want) {
			t.Errorf("%q missing in\n%s", want, screen)
		}
	}
	if _, err := Compare([]*Report{a, New("bench")}, []string{"a", "b"}); err == nil {
		t.Error("a report without an address must be rejected")
	}
}

func TestWritePrometheus(t *testing.T) {
	r := Demo("online")
	r.IPv4.Services[0].Service = "Net\"flix\\\n"
	r.Route = &route.Report{Method: "icmp", Paths: []route.Path{{Target: route.Target{Name: "Google"}, RTTms: 1.5, Verdict: route.Direct}}}
	var b strings.Builder
	if err := r.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	line := regexp.MustCompile(`^(# (HELP|TYPE) cii_[a-z_]+ .+|cii_[a-z_]+(\{[a-z_]+="(\\.|[^"\\])*"(,[a-z_]+="(\\.|[^"\\])*")*\})? -?[0-9.e+-]+)$`)
	types := map[string]int{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if !line.MatchString(l) {
			t.Errorf("not exposition format: %q", l)
		}
		if strings.HasPrefix(l, "# TYPE ") {
			types[strings.Fields(l)[2]]++
		}
	}
	for name, n := range types {
		if n != 1 {
			t.Errorf("metric family %s declared %d times", name, n)
		}
	}
	for _, want := range []string{
		`cii_address_info{point="IPv4",address="203.0.113.7",asn="64500",country="DE"} 1`,
		`cii_check_available{point="IPv4",group="Streaming",service="Net\"flix\\\n"} 1`,
		`cii_check_available{point="IPv4",group="AI",service="Kimi API (CN)"} 0`,
		`cii_check_answered{group="DNS",service="Cloudflare 1.1.1.1"} 1`,
		`cii_risk_score{point="IPv4",source="proxycheck.io"} 0`,
		`cii_route_rtt_ms{target="Google"} 1.5`,
		`cii_route_verdict{target="Google",verdict="direct"} 1`,
		`cii_bench_speed_mbps{direction="down"} 930`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s\n%s", want, out)
		}
	}
	b.Reset()
	r.Scrubbed().WritePrometheus(&b)
	if strings.Contains(b.String(), "203.0.113") || strings.Contains(b.String(), "64500") {
		t.Errorf("masked metrics leak:\n%s", b.String())
	}
}

func TestAnalyzeResolverExit(t *testing.T) {
	r := Demo("online")
	r.Bench = nil
	exit := func(country, reason string) probe.Result {
		return probe.Result{Group: censor.DNS, Service: censor.EgressPrefix + " (Google)", Status: probe.Yes, Country: country,
			Reason: reason, Detail: "198.51.100.53 AS64500 Example DNS"}
	}
	if same := analysed(t, r, "en"); strings.Contains(same, "resolver") {
		t.Errorf("a resolver in the address country was reported:\n%s", same)
	}
	r.Censor = append(r.Censor, exit("NL", "the resolver that asks on your behalf; it passes the client subnet on (ECS)"))
	abroad := analysed(t, r, "en")
	for _, want := range []string{
		"info | DNS queries leave through a resolver in NL, while the address is in DE | Behind a VPN or proxy this is a DNS leak",
		"info | The resolver passes your subnet on to name servers (ECS)",
	} {
		if !strings.Contains(abroad, want) {
			t.Errorf("%q missing:\n%s", want, abroad)
		}
	}
	r.Censor = append(r.Censor, probe.Result{Group: censor.Local, Service: "Default route", Status: probe.Partial, Reason: "through tunnel wg0"})
	if tunnel := analysed(t, r, "ru"); !strings.Contains(tunnel, "warn | DNS-запросы уходят через резолвер в NL, а адрес находится в DE") {
		t.Errorf("a leak behind a tunnel should be a warning:\n%s", tunnel)
	}
	screen := strings.Join(r.Screen(Style{Unicode: true, Width: 220}, "", nil), "\n")
	for _, want := range []string{"DNS exit  DE 203.0.113.53 AS64500 Example Net", "DNS exit  NL 198.51.100.53 AS64500 Example DNS"} {
		if !strings.Contains(screen, want) {
			t.Errorf("%q missing on screen:\n%s", want, screen)
		}
	}
	masked := strings.Join(r.Scrubbed().Screen(Style{Unicode: true, Width: 220}, "", nil), "\n")
	var js strings.Builder
	r.Scrubbed().WriteJSON(&js)
	for _, leak := range []string{"198.51.100", "203.0.113", "Example DNS", "64500", "Telekom"} {
		if strings.Contains(masked, leak) || strings.Contains(js.String(), leak) {
			t.Errorf("masked report leaks %q", leak)
		}
	}
	if !strings.Contains(masked, "DNS exit  DE •••") || !strings.Contains(masked, "DNS exit  NL •••") {
		t.Errorf("masked screen lost the resolver country:\n%s", masked)
	}
}

func TestResolverExitLines(t *testing.T) {
	exit := func(service, country, detail string) probe.Result {
		return probe.Result{Group: censor.DNS, Service: censor.EgressPrefix + service, Status: probe.Yes, Country: country, Detail: detail}
	}
	for name, c := range map[string]struct {
		rs   []probe.Result
		want []string
	}{
		"bare addresses": {[]probe.Result{exit(" (Akamai)", "", "203.0.113.53"), exit(" (Google)", "", "203.0.113.5")}, []string{"203.0.113.53", "203.0.113.5"}},
		"same resolver":  {[]probe.Result{exit(" (Akamai)", "DE", "203.0.113.53 AS64500 Example"), exit(" (Google)", "DE", "203.0.113.53 AS64500 Example")}, []string{"DE 203.0.113.53 AS64500 Example"}},
		"client subnet": {[]probe.Result{exit(" (Akamai)", "", "203.0.113.53"), exit(" (Google)", "", "203.0.113.53; client subnet 192.0.2.0/24")},
			[]string{"203.0.113.53"}},
		"not answered": {[]probe.Result{{Group: censor.DNS, Service: censor.EgressPrefix + " (Akamai)", Status: probe.Unknown, Detail: "198.18.0.7"}}, nil},
	} {
		if got := resolverExits(c.rs); !slices.Equal(got, c.want) {
			t.Errorf("%s = %q, want %q", name, got, c.want)
		}
	}
}

func TestAnalyzeTransport(t *testing.T) {
	r := Demo("online")
	r.Bench = nil
	r.Censor = slices.DeleteFunc(r.Censor, func(res probe.Result) bool { return res.Group == censor.Transport })
	r.Censor = append(r.Censor,
		probe.Result{Group: censor.Transport, Service: "NAT (STUN)", Status: probe.Partial, Detail: "100.64.3.9:40000 → 198.51.100.9:51000, 198.51.100.9:51001",
			Reason: "symmetric NAT: each destination gets its own mapping, peer-to-peer needs a relay; carrier-grade NAT (local address from 100.64.0.0/10)"},
		probe.Result{Group: censor.Transport, Service: "QUIC www.example.org", Status: probe.No, Reason: "no QUIC answer on UDP 443: blocked, filtered or not offered"},
		probe.Result{Group: censor.Transport, Service: "QUIC www.example.net", Status: probe.Yes},
		probe.Result{Group: censor.Local, Service: "Interface MTU", Status: probe.Yes, Reason: "1420 on wg0"},
		probe.Result{Group: censor.Transport, Service: "Path MTU", Status: probe.Partial, Detail: "192.0.2.1",
			Reason: "1372 bytes; larger packets vanish without an ICMP notice, so path MTU discovery cannot work (black hole)"},
		probe.Result{Group: censor.DPI, Service: "blocked.example HTTPS", Status: probe.No,
			Reason: "blocked by SNI: TLS handshake connection reset, while the same address answers a handshake without the name"},
		probe.Result{Group: censor.DPI, Service: "blocked.example HTTP", Status: probe.No,
			Reason: "blocked by Host header: connection reset after request, while the same address answers a request without the name"})
	out := analysed(t, r, "en")
	for _, want := range []string{
		"info | NAT is symmetric |", "info | Carrier-grade NAT: the public address is shared with other subscribers |",
		"info | UDP leaves through another address than HTTP |", "info | QUIC to www.example.org failed while www.example.net worked | UDP 443 itself gets through",
		"info | Interface MTU is 1420 on wg0 |", "warn | Blocked by name (SNI or Host), not by address: blocked.example |",
		"warn | Large packets vanish on the way: path MTU is 1372 bytes | No ICMP notice comes back",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q missing:\n%s", want, out)
		}
	}
	if strings.Contains(out, "QUIC (HTTP/3) does not get through") || strings.Count(out, "blocked.example") != 2 {
		t.Errorf("QUIC was called blocked while a target worked, or a host was repeated:\n%s", out)
	}
	quicOnly := &Report{Tool: Tool{Name: "cii"}, IPv4: &Host{Address: "203.0.113.7"}, Censor: []probe.Result{
		{Group: censor.Transport, Service: "QUIC www.example.org", Status: probe.No, Reason: "no QUIC answer on UDP 443"},
		{Group: censor.Transport, Service: "QUIC www.example.net", Status: probe.No, Reason: "no QUIC answer on UDP 443"},
		{Group: censor.Transport, Service: "QUIC www.example.com", Status: probe.Unknown, Reason: "interrupted during the QUIC handshake"}}}
	if all := analysed(t, quicOnly, "ru"); !strings.Contains(all, "QUIC (HTTP/3) не проходит: www.example.org, www.example.net") || strings.Contains(all, "example.com") {
		t.Errorf("every target failed:\n%s", all)
	}
	tampered := &Report{Tool: Tool{Name: "cii"}, IPv4: &Host{Address: "203.0.113.7"}, Censor: []probe.Result{
		{Group: censor.Transport, Service: "QUIC www.example.org", Status: probe.No, Reason: "invalid certificate in the QUIC handshake"},
		{Group: censor.Transport, Service: "QUIC www.example.net", Status: probe.Yes}}}
	out = analysed(t, tampered, "en")
	if !strings.Contains(out, "warn | QUIC handshake broke off: www.example.org: invalid certificate in the QUIC handshake") || strings.Contains(out, "failed while") {
		t.Errorf("a certificate failure was explained away as a quiet server:\n%s", out)
	}
	r.Censor = []probe.Result{
		{Group: censor.Transport, Service: "NAT (STUN)", Status: probe.No, Reason: "no answer from STUN servers: UDP is blocked or filtered"},
		{Group: censor.Local, Service: "Interface MTU", Status: probe.Yes, Reason: "1500 on eth0"},
		{Group: censor.Local, Service: "Interface MTU", Status: probe.Yes, Reason: "9000 on eth1"},
		{Group: censor.Transport, Service: "Path MTU", Status: probe.Yes, Reason: "1500 bytes: full-size packets get through"},
	}
	ru := analysed(t, r, "ru")
	if !strings.Contains(ru, "warn | UDP не проходит: не ответил ни один STUN-сервер") || strings.Contains(ru, "MTU") {
		t.Errorf("blocked UDP or a full-size MTU:\n%s", ru)
	}
	for reason, want := range map[string]string{
		"1400 bytes; larger packets get an ICMP \"too big\" notice (MTU 1400), so path MTU discovery works": "info | MTU пути — 1400 байт | Что-то по пути",
		"1400 bytes; larger packets do not get through":                                                     "info | MTU пути — 1400 байт |",
		"1420 bytes, the MTU of wg0 itself":                                                                 "",
		"1400 bytes, as much as this host sends":                                                            "",
	} {
		pm := &Report{Tool: Tool{Name: "cii"}, IPv4: &Host{Address: "203.0.113.7"}, Censor: []probe.Result{{Group: censor.Transport, Service: "Path MTU", Status: probe.Yes, Reason: reason}}}
		got := analysed(t, pm, "ru")
		if want == "" && strings.Contains(got, "MTU") || want != "" && !strings.Contains(got, want) {
			t.Errorf("path MTU %q:\n%s", reason, got)
		}
	}
	screen := strings.Join(r.Screen(Style{Unicode: true, Width: 220}, "", nil), "\n")
	if !strings.Contains(screen, "✗ Transport: NAT (STUN) no answer from STUN servers") {
		t.Errorf("transport finding on screen:\n%s", screen)
	}
	r.Censor = []probe.Result{{Group: censor.Transport, Service: "NAT (STUN)", Status: probe.Yes, Detail: "192.168.1.5:40000 → 203.0.113.7:51000", Reason: "NAT with one mapping for every destination: peer-to-peer can work"}}
	if same := analysed(t, r, "en"); strings.Contains(same, "UDP") || strings.Contains(same, "NAT") {
		t.Errorf("an ordinary NAT with the same address was reported:\n%s", same)
	}
	var js strings.Builder
	r.Scrubbed().WriteJSON(&js)
	if strings.Contains(js.String(), "192.168.1.5") || strings.Contains(js.String(), "51000") {
		t.Errorf("masked report keeps the NAT mapping:\n%s", js.String())
	}
}

func TestUnreachableStack(t *testing.T) {
	stack := func(failed, ok int) *Host {
		h := &Host{Address: "2001:db8::7"}
		var rs []probe.Result
		for i := range failed {
			rs = append(rs, probe.Result{Group: services.AI, Service: fmt.Sprintf("API %d", i), Status: probe.Failed, Reason: netx.ReasonUnreachable})
		}
		for i := range ok {
			rs = append(rs, probe.Result{Group: services.Web, Service: fmt.Sprintf("Site %d", i), Status: probe.Yes})
		}
		rs = append(rs, probe.Result{Group: risk.Network, Service: "Known ranges", Status: probe.Yes},
			probe.Result{Group: services.Web, Service: "Slow", Status: probe.Failed, Reason: "timeout"})
		h.SetServices(rs)
		return h
	}
	for name, c := range map[string]struct {
		host   *Host
		screen string
		find   string
	}{
		"none":    {stack(12, 0), "Reach     ⚠ no route to 12 of 13 destinations", "warn | IPv6 is only partly routed: no route to 12 of 13 destinations"},
		"partial": {stack(8, 20), "Reach     ⚠ no route to 8 of 29 destinations", "warn | IPv6 is only partly routed: no route to 8 of 29 destinations"},
		"few":     {stack(4, 0), "", ""},
		"rare":    {stack(6, 40), "", ""},
	} {
		r := &Report{Tool: Tool{Name: "cii"}, IPv4: &Host{Address: "203.0.113.7"}, IPv6: c.host}
		screen := strings.Join(r.Screen(Style{Unicode: true, Width: 200}, "", nil), "\n")
		out := analysed(t, r, "en")
		if c.screen == "" {
			if strings.Contains(screen, "Reach") || strings.Contains(out, "routed") || strings.Contains(out, "no working route") {
				t.Errorf("%s: reported\n%s\n%s", name, screen, out)
			}
			continue
		}
		if !strings.Contains(screen, c.screen) {
			t.Errorf("%s: %q missing\n%s", name, c.screen, screen)
		}
		if !strings.Contains(out, c.find) || strings.Contains(out, "IPv6: IPv6") {
			t.Errorf("%s: %q missing\n%s", name, c.find, out)
		}
	}
	all := stack(9, 0)
	all.Services = all.Services[:9]
	all.SetServices(all.Services)
	r := &Report{Tool: Tool{Name: "cii"}, IPv6: all}
	if out := analysed(t, r, "en"); !strings.Contains(out, "alert | IPv6 has an address but no working route: all 9 checks failed") {
		t.Errorf("no route at all:\n%s", out)
	}
	if ru := analysed(t, r, "ru"); !strings.Contains(ru, "IPv6: адрес есть, но рабочего маршрута нет — все 9 проверок") || strings.Contains(ru, "IPv6: IPv6") {
		t.Errorf("russian:\n%s", ru)
	}
	screen := strings.Join(r.Screen(Style{Unicode: true, Width: 200, Lang: "ru"}, "", nil), "\n")
	if !strings.Contains(screen, "Связь     ⚠ нет маршрута ни к одному из 9 адресатов") {
		t.Errorf("russian screen:\n%s", screen)
	}
}

func TestLeadingNumber(t *testing.T) {
	for in, want := range map[string]int{"1420 on wg0": 1420, "1500 on eth0": 1500, "9000": 9000, "on eth0": math.MaxInt, "": math.MaxInt, "0 on lo": math.MaxInt, "-5 x": math.MaxInt} {
		if got := leadingNumber(in); got != want {
			t.Errorf("leadingNumber(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestUnconfirmedAddress(t *testing.T) {
	h := NewHost(ipdetect.Address{Address: netip.MustParseAddr("2001:db8::7"), Source: ipdetect.SourceUnconfirmed}, nil)
	r := &Report{Tool: Tool{Name: "cii"}, IPv4: &Host{Address: "203.0.113.7"}, IPv6: h}
	for lang, want := range map[string][2]string{
		"en": {"2001:db8::7 (from the interface, unconfirmed)", "warn | IPv6: no echo service answered; the address is the one on the interface"},
		"ru": {"2001:db8::7 (с интерфейса, не подтверждён)", "warn | IPv6: ни один echo-сервис не ответил; адрес взят с интерфейса"},
	} {
		screen := strings.Join(r.Screen(Style{Unicode: true, Width: 200, Lang: lang}, "", nil), "\n")
		if !strings.Contains(screen, want[0]) {
			t.Errorf("%s screen lacks %q:\n%s", lang, want[0], screen)
		}
		if out := analysed(t, r, lang); !strings.Contains(out, want[1]) || strings.Contains(out, "IPv6: IPv6") {
			t.Errorf("%s analysis lacks %q:\n%s", lang, want[1], out)
		}
	}
	confirmed := NewHost(ipdetect.Address{Address: netip.MustParseAddr("2001:db8::7"), Source: "echo:test"}, nil)
	r.IPv6 = confirmed
	if out := analysed(t, r, "en"); strings.Contains(out, "interface") {
		t.Errorf("a confirmed address was flagged:\n%s", out)
	}
	var js strings.Builder
	h.Address = "2001:db8::7"
	r.IPv6 = h
	r.Scrubbed().WriteJSON(&js)
	if strings.Contains(js.String(), "2001:db8") || !strings.Contains(js.String(), ipdetect.SourceUnconfirmed) {
		t.Errorf("masked report:\n%s", js.String())
	}
}
