package main

import (
	"bytes"
	"errors"
	"github.com/arngory/cii/internal/ledger"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arngory/cii/internal/netx"
	"github.com/arngory/cii/internal/report"
	"github.com/arngory/cii/internal/runlog"
)

func TestParseSize(t *testing.T) {
	good := map[string]int64{
		"1":                   1,
		"4k":                  4 << 10,
		" 64M ":               64 << 20,
		"1G":                  1 << 30,
		"8589934591G":         8589934591 << 30,
		"9223372036854775807": 9223372036854775807,
	}
	for in, want := range good {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "x", "0", "-1G", "G", "1T", "8589934592G", "9999999999G", "9007199254740992K", "99999999999999999999"} {
		if got, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) = %d, want error", in, got)
		}
	}
}

func TestClipRunes(t *testing.T) {
	if got := clipRunes("… 12 more lines", 6); got != "… 12 …" {
		t.Errorf("clipRunes = %q", got)
	}
	if got := clipRunes("short", 10); got != "short" {
		t.Errorf("clipRunes = %q", got)
	}
}

func TestExitsAndProxyLabel(t *testing.T) {
	c := common{proxy: "socks5://user:secret@203.0.113.9:1080, http://proxy.example:3128"}
	ex := c.exits()
	if len(ex) != 2 || ex[0].label != "exit 1" || ex[1].c.proxy != "http://proxy.example:3128" || ex[0].via != "socks5://203.0.113.9:1080" {
		t.Fatalf("exits = %+v", ex)
	}
	if one := (&common{proxy: " http://p.example:1, "}).exits(); len(one) != 1 || one[0].label != "" || one[0].c.proxy != "http://p.example:1" {
		t.Errorf("single proxy = %+v", one)
	}
	if v6 := (&common{v6: true, proxy: "http://a.example:1,http://b.example:1"}).exits(); v6[0].family != netx.IPv6 || v6[1].family != netx.IPv6 {
		t.Errorf("-6 exits = %+v", v6)
	}
	if got := proxyLabel("socks5://u:p@203.0.113.9:1080"); got != "socks5://203.0.113.9:1080" {
		t.Errorf("masked label = %q", got)
	}
}

func TestLoadReportFromLogAndJSON(t *testing.T) {
	dir := t.TempDir()
	rep := report.Demo("online")
	var js bytes.Buffer
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	logPath, err := runlog.Write(dir, time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC), []byte("frame text\n\n"), []byte(runlog.JSONMarker), js.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, "r.json")
	if err := os.WriteFile(jsonPath, js.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{logPath, jsonPath} {
		r, err := loadReport(p)
		if err != nil || r.IPv4 == nil || r.IPv4.Address != "203.0.113.7" {
			t.Fatalf("loadReport(%s) = %+v, %v", p, r, err)
		}
		if m := r.Scrubbed(); m.IPv4.Address != "•••" || !m.Masked {
			t.Errorf("masked past report = %+v", m.IPv4)
		}
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"other/v9"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadReport(bad); err == nil || !strings.Contains(err.Error(), "unsupported report schema") {
		t.Errorf("foreign schema = %v", err)
	}
	if reps, err := loadReports([]string{bad, logPath, jsonPath}, false); err != nil || len(reps) != 2 {
		t.Errorf("lenient load = %d reports, %v", len(reps), err)
	}
	if _, err := loadReports([]string{bad, logPath}, true); err == nil {
		t.Error("a named unreadable file must be an error")
	}
	if _, err := loadReports([]string{bad}, false); err == nil {
		t.Error("no readable logs must be an error")
	}
}

func TestParseChoice(t *testing.T) {
	for in, want := range map[string]string{
		"":    "ip",
		" 1 ": "ip",
		"2m":  "ip --extended --mask",
		"2M":  "ip --extended --mask",
		"3":   "ip --extended --route --bench",
		"5m":  "censor --mask",
		"10":  "data update",
		"10m": "data update",
		"09":  "analyze",
	} {
		got, err := parseChoice(in)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("parseChoice(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	if !choicePattern.MatchString("2M") || choicePattern.MatchString("route") {
		t.Error("the command-line gate must accept 2M and leave command names alone")
	}
	if _, err := parseChoice("0"); !errors.Is(err, errMenuExit) {
		t.Errorf("0 = %v", err)
	}
	for _, bad := range []string{"11", "99", "m", "2x", "1 2", "-1", "123"} {
		if got, err := parseChoice(bad); err == nil {
			t.Errorf("parseChoice(%q) = %v, want error", bad, got)
		}
	}
	for i, it := range menu {
		if it.title["en"] == "" || it.title["ru"] == "" || it.hint["en"] == "" || it.hint["ru"] == "" || len(it.args) == 0 {
			t.Errorf("menu item %d incomplete: %+v", i+1, it)
		}
	}
}

func TestWatchStep(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CII_LOG_DIR", filepath.Join(dir, "logs"))
	prev, cur := report.Demo("online"), report.Demo("online")
	cur.GeneratedAt = cur.GeneratedAt.Add(30 * time.Minute)
	cur.IPv4.Services[0].Status = "no"
	c := &common{noColor: true, lang: "en", promFile: filepath.Join(dir, "cii.prom"), svg: filepath.Join(dir, "cii.svg"), html: filepath.Join(dir, "cii.html")}
	old := os.Stdout
	rd, wr, _ := os.Pipe()
	os.Stdout = wr
	err1 := watchStep(c, 2, prev, cur)
	err2 := watchStep(c, 3, cur, cur)
	wr.Close()
	os.Stdout = old
	var buf bytes.Buffer
	buf.ReadFrom(rd)
	out := buf.String()
	if err1 != nil || err2 != nil {
		t.Fatalf("watchStep: %v %v", err1, err2)
	}
	if !strings.Contains(out, "Streaming: Netflix") || !strings.Contains(out, "run 3: no changes") {
		t.Errorf("watch output:\n%s", out)
	}
	if prom, err := os.ReadFile(c.promFile); err != nil || !strings.Contains(string(prom), "cii_check_available") {
		t.Errorf("metrics file: %v", err)
	}
	if svg, err := os.ReadFile(c.svg); err != nil || !strings.Contains(string(svg), "<svg") {
		t.Errorf("svg not refreshed by watch: %v", err)
	}
	if page, err := os.ReadFile(c.html); err != nil || !strings.Contains(string(page), "<pre>") || !strings.Contains(string(page), "Netflix") {
		t.Errorf("html not refreshed by watch: %v", err)
	}
	if logs, _ := runlog.List(filepath.Join(dir, "logs")); len(logs) != 2 {
		t.Errorf("logs written = %d, want 2", len(logs))
	}
}

func TestMenuFitsNarrowTerminals(t *testing.T) {
	for _, lang := range []string{"en", "ru"} {
		for _, width := range []int{40, 50, 60} {
			for _, l := range menuLines(lang, width) {
				if n := len([]rune(l)); n > width {
					t.Errorf("%s width %d: menu line is %d wide: %q", lang, width, n, l)
				}
			}
			if n := len([]rune(menuPrompt(lang, width))); n >= width {
				t.Errorf("%s width %d: prompt is %d wide", lang, width, n)
			}
		}
		if wide := menuLines(lang, 140); !strings.Contains(wide[0], menu[0].hint[lang]) {
			t.Errorf("%s: hints missing on a wide terminal: %q", lang, wide[0])
		}
	}
	if got := wrapWords("one two three four", 10); len(got) != 2 || got[0] != "one two" || got[1] != "three four" {
		t.Errorf("wrapWords = %q", got)
	}
}

func TestFooterNamesTheChosenResolver(t *testing.T) {
	r := report.Demo("online")
	r.Network = append(r.Network, ledger.Entry{Module: netx.DNSModule, Host: "9.9.9.9", Proto: "dot", Requests: 12, Purpose: "dns: name lookups via Quad9 over TLS"})
	if got := strings.Join(footer(r, true, "en", "", nil), " · "); !strings.Contains(got, "DNS: Quad9 over TLS") {
		t.Errorf("footer = %q", got)
	}
	if got := strings.Join(footer(report.Demo("online"), true, "en", "", nil), " · "); strings.Contains(got, "DNS:") {
		t.Errorf("footer without a chosen resolver = %q", got)
	}
}

func TestDNSFlag(t *testing.T) {
	for spec, want := range map[string]string{"": "", "system": "", "cznic": "CZ.NIC ODVR over TLS", "192.0.2.53": "192.0.2.53"} {
		empty := filepath.Join(t.TempDir(), "empty.yaml")
		os.WriteFile(empty, nil, 0o600)
		c := common{dns: spec, cfgPath: empty}
		o, err := c.baseOptions()
		got := ""
		if o.DNS != nil {
			got = o.DNS.Label()
		}
		if err != nil || got != want {
			t.Errorf("--dns %q = %q, %v", spec, got, err)
		}
	}
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cfg, []byte("dns: quad9\n"), 0o600)
	c := common{cfgPath: cfg}
	if o, err := c.baseOptions(); err != nil || o.DNS == nil || o.DNS.Name != "Quad9" || len(must(c.dnsRules())) != 4 {
		t.Errorf("config dns = %+v, %v", o.DNS, err)
	}
	c = common{cfgPath: cfg, dns: "system"}
	if o, _ := c.baseOptions(); o.DNS != nil || must(c.dnsRules()) != nil {
		t.Errorf("--dns system did not override the config: %+v", o.DNS)
	}
	c = common{cfgPath: cfg, offline: true}
	if must(c.dnsRules()) != nil {
		t.Error("an offline run declares a resolver")
	}
	if _, err := (&common{dns: "bogus"}).baseOptions(); err == nil {
		t.Error("an unknown resolver was accepted")
	}
	if _, err := (&common{dns: "bogus"}).dnsRules(); err == nil {
		t.Error("--plan would print a plan for an unknown resolver")
	}
	broken := filepath.Join(t.TempDir(), "broken.yaml")
	os.WriteFile(broken, []byte("dns: [quad9\n"), 0o600)
	if _, err := (&common{cfgPath: broken}).baseOptions(); err == nil {
		t.Error("a broken config was ignored, so its dns setting silently fell back to the system resolver")
	}
	if _, err := (&common{cfgPath: filepath.Join(t.TempDir(), "missing.yaml")}).baseOptions(); err == nil {
		t.Error("a missing explicit --config was ignored")
	}
}

func must(rules []netx.Rule, err error) []netx.Rule {
	if err != nil {
		panic(err)
	}
	return rules
}

func TestNewNetWarnsOnceAboutAFailedDeviceBinding(t *testing.T) {
	deviceWarned.Clear()
	t.Cleanup(deviceWarned.Clear)
	old := os.Stderr
	rd, wr, _ := os.Pipe()
	os.Stderr = wr
	opts := netx.Options{Family: netx.IPv4, Source: netip.MustParseAddr("127.0.0.1"), Iface: "cii-no-such-if1"}
	newNet(opts, netx.NewPolicy(), ledger.New())
	newNet(opts, netx.NewPolicy(), ledger.New())
	newNet(netx.Options{Family: netx.IPv4}, netx.NewPolicy(), ledger.New())
	wr.Close()
	os.Stderr = old
	var buf bytes.Buffer
	buf.ReadFrom(rd)
	if got := buf.String(); strings.Count(got, "--iface cii-no-such-if1: only the source address is bound (") != 1 {
		t.Errorf("stderr = %q", got)
	}
}

func TestWarningsWaitForTheLiveScreen(t *testing.T) {
	old := os.Stderr
	rd, wr, _ := os.Pipe()
	os.Stderr = wr
	holdWarnings()
	warn("first")
	holdWarnings()
	warn("second")
	releaseWarnings()
	early := len(stderrHold.pending)
	releaseWarnings()
	warn("third")
	wr.Close()
	os.Stderr = old
	var buf bytes.Buffer
	buf.ReadFrom(rd)
	if early != 2 || buf.String() != "first\nsecond\nthird\n" {
		t.Errorf("held %d, stderr = %q", early, buf.String())
	}
}
