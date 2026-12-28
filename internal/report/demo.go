package report

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/arngory/cii/internal/bench"
	"github.com/arngory/cii/internal/censor"
	"github.com/arngory/cii/internal/geodb"
	"github.com/arngory/cii/internal/ipdetect"
	"github.com/arngory/cii/internal/ledger"
	"github.com/arngory/cii/internal/probe"
	"github.com/arngory/cii/internal/region"
	"github.com/arngory/cii/internal/risk"
	"github.com/arngory/cii/internal/services"
)

func demoFacts(usage, company string, score, level int, flags map[probe.Flag]bool) *probe.Facts {
	f := &probe.Facts{Usage: usage, Company: company, Flags: flags}
	if score >= 0 {
		f.Score, f.Level = &score, &level
	}
	return f
}

func demoResults(group probe.Group, status probe.Status, country string, names ...string) []probe.Result {
	out := make([]probe.Result, 0, len(names))
	for _, name := range names {
		name, extended := strings.CutSuffix(name, "*")
		out = append(out, probe.Result{Group: group, Service: name, Status: status, Country: country, Extended: extended})
	}
	return out
}

func demoHosts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("site-%d.example", i+1)
	}
	return out
}

func Demo(mode string) *Report {
	r := New(mode)
	r.GeneratedAt = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	geo := []geodb.Record{
		{Source: "dbip-country-lite", Country: "DE", CountryName: "Germany"},
		{Source: "dbip-asn-lite", ASN: 64500, ASOrg: "Example Net"},
	}
	v4 := NewHost(ipdetect.Address{Address: netip.MustParseAddr("203.0.113.7"), Source: "echo:cloudflare+ipify"}, geo)
	clean := map[probe.Flag]bool{probe.Proxy: false, probe.VPN: false, probe.Tor: false, probe.Hosting: false}
	proxyOnly := map[probe.Flag]bool{probe.Proxy: false}
	eu := probe.Group("EU")
	v4.SetServices(slices.Concat(
		demoResults(services.Streaming, probe.Yes, "DE", "Netflix", "Prime Video", "Disney+*", "Spotify signup*", "YouTube Premium*", "DAZN*"),
		demoResults(services.Web, probe.Yes, "", "Reddit", "Wikipedia editing"),
		demoResults(services.AI, probe.Yes, "", "ChatGPT app", "NotebookLM", "OpenAI API", "Anthropic API", "Grok API", "Mistral API", "Groq API", "Cohere API",
			"DeepSeek API", "Qwen API", "Kimi API", "GLM API", "MiniMax API", "SiliconFlow API (CN)"),
		demoResults(services.AI, probe.No, "", "Qwen API (CN)", "Kimi API (CN)", "GLM API (CN)", "MiniMax API (CN)", "Doubao API (CN)"),
		demoResults(eu, probe.Yes, "", "Paramount+", "HBO Max", "Megogo", "Acorn TV", "Shudder", "ZDF", "Rakuten TV*", "Sky DE*"),
		demoResults(eu, probe.No, "", "SkyShowTime", "BritBox", "Setanta Sports*", "Hotstar", "Channel 4", "BBC iPlayer", "Canal+", "Molotov", "Rai Play", "Sky CH",
			"Sky Go*", "ITVX*", "Channel 5*", "Videoland*"),
		[]probe.Result{
			{Group: risk.Reputation, Service: "proxycheck.io", Status: probe.Yes, Country: "DE", Detail: "Residential; risk 0",
				Facts: demoFacts("isp", "", 0, 0, clean)},
			{Group: risk.Reputation, Service: "ipinfo.io", Status: probe.Yes, Country: "DE", Detail: "ASN type isp", Extended: true,
				Facts: demoFacts("isp", "isp", -1, 0, clean)},
			{Group: risk.Reputation, Service: "Scamalytics", Status: probe.Yes, Country: "DE", Detail: "risk 4", Extended: true,
				Facts: demoFacts("", "", 4, 0, map[probe.Flag]bool{probe.Proxy: false, probe.VPN: false, probe.Tor: false, probe.Hosting: false, probe.Bot: false})},
			{Group: risk.Reputation, Service: "ip2location.com", Status: probe.Yes, Country: "DE", Detail: "usage ISP", Extended: true,
				Facts: demoFacts("isp", "", 3, 0, clean)},
			{Group: risk.Network, Service: risk.PTRService, Status: probe.Yes, Detail: "host-7.example.net"},
		},
		demoResults(risk.DNSBL, probe.Yes, "", "zen.spamhaus.org", "bl.spamcop.net", "psbl.surriel.com", "bl.mailspike.net", "dnsbl.dronebl.org", "dnsbl-1.uceprotect.net", "all.s5h.net"),
		[]probe.Result{
			{Group: risk.Mail, Service: "Outbound SMTP (25)", Status: probe.No, Detail: "connection timed out, port 25 likely filtered"},
			{Group: risk.Network, Service: "PeeringDB", Status: probe.Yes, Detail: "AS64500 Cable/DSL/ISP"},
			{Group: risk.Network, Service: "Known ranges", Status: probe.Yes, Detail: "not in: tor-exits, aws, gcp"},
		},
	))
	v4.SetRegion(region.Summarize(slices.Concat(
		[]probe.Result{
			{Group: region.GeoIP, Service: "ipquery.io", Status: probe.OK, Country: "DE", Facts: demoFacts("", "", 0, 0, clean)},
			{Group: region.GeoIP, Service: "ip-api.com", Status: probe.OK, Country: "DE",
				Facts: demoFacts("", "", -1, 0, map[probe.Flag]bool{probe.Proxy: false, probe.Hosting: false})},
			{Group: region.GeoIP, Service: "ip2location.io", Status: probe.OK, Country: "DE", Facts: demoFacts("", "", -1, 0, proxyOnly)},
		},
		demoResults(region.GeoIP, probe.OK, "DE", "DB-IP", "ipinfo.io", "ipapi.co", "ifconfig.co", "country.is", "geojs.io", "ipbase.com", "ipwho.is"),
		demoResults(region.Platform, probe.OK, "DE", "Cloudflare", "Google", "YouTube", "Reddit", "Deezer", "TikTok", "Apple", "Steam", "Microsoft", "Ookla",
			"JetBrains", "PlayStation", "Twitch*", "ChatGPT*", "Claude*", "Netflix*"),
		[]probe.Result{
			{Group: region.CDN, Service: "Cloudflare", Status: probe.OK, Country: "DE", IATA: "FRA"},
			{Group: region.CDN, Service: "Fastly", Status: probe.OK, Country: "DE", IATA: "FRA"},
			{Group: region.CDN, Service: "YouTube", Status: probe.OK, Country: "DE", IATA: "FRA"},
			{Group: region.Registry, Service: "RIPEstat", Status: probe.OK, Country: "DE", Detail: "203.0.113.0/24 · AS64500 EXAMPLE-NET"},
			{Group: region.Registry, Service: "RDAP (RIR)", Status: probe.OK, Country: "DE", Detail: "EXAMPLE-NET"},
		},
	)))
	r.IPv4 = v4
	r.IPv6 = NewHost(ipdetect.Address{Error: "no IPv6 connectivity"}, nil)
	if mode != "lookup" {
		r.SetCensor(slices.Concat(
			demoResults(censor.DNS, probe.Yes, "", "Cloudflare 1.1.1.1", "Google 8.8.8.8", "Port 53 interception (OpenDNS)", "Port 53 interception (Google)"),
			[]probe.Result{{Group: censor.DNS, Service: censor.EgressPrefix + " (Akamai)", Status: probe.Yes, Country: "DE",
				Reason: "the resolver that asks on your behalf", Detail: "203.0.113.53 AS64500 Example Net"}},
			demoResults(censor.DPI, probe.Yes, "", demoHosts(18)...),
			demoResults(censor.Geoblock, probe.Yes, "", demoHosts(10)...),
			demoResults(censor.Telegram, probe.Yes, "", "DC1", "DC2", "DC3", "DC4", "DC5"),
			demoResults(censor.Portal, probe.Yes, "", "Google", "Apple", "Arch Linux"),
			[]probe.Result{
				{Group: censor.Transport, Service: "NAT (STUN)", Status: probe.Yes, Reason: "no NAT", Detail: "203.0.113.7"},
				{Group: censor.Transport, Service: "Path MTU", Status: probe.Yes, Reason: "1500 bytes: full-size packets get through", Detail: "1500 bytes to 1.1.1.1"},
				{Group: censor.Transport, Service: "QUIC www.google.com", Status: probe.Yes, Reason: "handshake completed (h3)"},
				{Group: censor.Transport, Service: "QUIC www.cloudflare.com", Status: probe.Yes, Reason: "handshake completed (h3)"},
			},
		))
		r.SetBench(&bench.Report{
			System: bench.System{OS: "linux", Kernel: "6.12.0", Arch: "amd64", Distro: "Debian GNU/Linux 13", CPUs: 2, CPUModel: "Example CPU @ 2.10GHz", AESNI: true,
				MemTotal: 2 << 30, MemFree: 1 << 30, Virt: "kvm", Uptime: 86400 * 3, Load1: 0.12},
			CPU:   &bench.CPUReport{Threads: 2, Single: bench.CPUScore{SHA256MBps: 280, AESGCMMBps: 1300, DeflateMBps: 60, Score: 180}, Multi: bench.CPUScore{Score: 350}},
			Speed: &bench.Speed{Server: "speed.cloudflare.com", Colo: "FRA", LatencyMs: 4.2, DownMbps: 930, UpMbps: 610},
			Iperf: []bench.IperfRun{
				{Server: bench.IperfServer{Host: "iperf.example.net", Provider: "Example", Location: "Frankfurt, DE"}, Client: "cii", Port: 5201, SendMbps: 880, RecvMbps: 910, Streams: 4},
			},
		})
	}
	r.Network = []ledger.Entry{{Module: "ipdetect", Host: "www.cloudflare.com", Proto: "https", Requests: 1, Purpose: "public IP echo (cloudflare)"}}
	return r
}

const (
	demoWide   = 124
	demoNarrow = 60
)

type DemoImage struct {
	File, Lang string
	Width      int
}

var socialChecks = map[string]bool{
	"Netflix": true, "Disney+": true, "YouTube Premium": true, "Spotify signup": true, "Reddit": true, "Wikipedia editing": true,
	"ChatGPT app": true, "OpenAI API": true, "Anthropic API": true, "DeepSeek API": true, "HBO Max": true, "ZDF": true, "BBC iPlayer": true, "Canal+": true,
	"proxycheck.io": true, "ipinfo.io": true, "Scamalytics": true, risk.PTRService: true,
	"zen.spamhaus.org": true, "bl.spamcop.net": true, "Outbound SMTP (25)": true,
}

func SocialSVG() ([]byte, error) {
	r := Demo("online")
	r.IPv6 = nil
	r.IPv4.Services = slices.DeleteFunc(r.IPv4.Services, func(res probe.Result) bool { return !socialChecks[res.Service] })
	for i := range r.IPv4.Services {
		if r.IPv4.Services[i].Group == risk.Mail {
			r.IPv4.Services[i].Detail = "port 25 filtered"
		}
	}
	for i := range r.IPv4.Region.Results {
		r.IPv4.Region.Results[i].Facts = nil
	}
	r.Bench.System = bench.System{Distro: r.Bench.System.Distro, CPUs: r.Bench.System.CPUs, CPUModel: r.Bench.System.CPUModel}
	return demoSVG(r, "en", twoColumns)
}

func DemoSVG(lang string, width int) ([]byte, error) {
	return demoSVG(Demo("online"), lang, width)
}

func demoSVG(r *Report, lang string, width int) ([]byte, error) {
	lines := r.Screen(Style{Color: true, Unicode: true, Width: width, Lang: lang}, r.Tool.Name+" demo", []string{Legend(r, true, lang), "* " + Translate(lang, "--extended check")})
	var b bytes.Buffer
	err := WriteSVG(&b, lines)
	return b.Bytes(), err
}

func DemoImages() []DemoImage {
	return []DemoImage{
		{"demo-en.svg", "en", demoWide},
		{"demo-ru.svg", "ru", demoWide},
		{"demo-en-narrow.svg", "en", demoNarrow},
		{"demo-ru-narrow.svg", "ru", demoNarrow},
	}
}
