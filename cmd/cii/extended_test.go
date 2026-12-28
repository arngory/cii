package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/cii/internal/config"
	"github.com/arngory/cii/internal/ledger"
	"github.com/arngory/cii/internal/netx"
	"github.com/arngory/cii/internal/probe"
	"github.com/arngory/cii/internal/region"
	"github.com/arngory/cii/internal/report"
	"github.com/arngory/cii/internal/risk"
	"github.com/arngory/cii/internal/services"
)

func extendedChecks(catalogs []string) []probe.Check {
	keys := config.Keys{}
	return slices.Concat(region.Select(keys, true), services.Select(keys, true), risk.Checks(keys, true), services.SelectRegional(catalogs, keys, true))
}

func TestExtendedRunStaysWithinPolicy(t *testing.T) {
	var all []string
	for _, c := range services.Catalogs {
		all = append(all, c.Code)
	}
	checks := extendedChecks(all)
	tape := &cassette{entries: map[string]recording{}, played: map[string]int{}}
	led := ledger.New()
	n := netx.New(netx.Options{Family: netx.IPv4, Transport: tape}, netx.NewPolicy(probe.Rules(checks)...), led)
	results := probe.Run(context.Background(), probe.Env{Nets: map[netx.Family]*netx.Net{netx.IPv4: n}}, netx.IPv4, netip.MustParseAddr("203.0.113.7"), checks)
	if len(tape.unmatched) < len(checks)/2 {
		t.Errorf("%d requests for %d checks", len(tape.unmatched), len(checks))
	}
	for _, key := range tape.unmatched {
		if strings.Contains(key, "{ip}") || strings.Contains(key, "%7Bip%7D") {
			t.Errorf("address placeholder was not filled in: %s", key)
		}
	}
	for _, e := range led.Entries() {
		if e.Blocked > 0 {
			t.Errorf("a check contacts a host its rules do not declare: %+v", e)
		}
	}
	for _, r := range results {
		if r.Status == probe.Yes || r.Status == probe.OK {
			t.Errorf("%s / %s = %s on a 503 answer", r.Group, r.Service, r.Status)
		}
	}
}

func TestDemoShowsEveryCheck(t *testing.T) {
	r := report.Demo("online")
	shown := map[string]bool{}
	for _, res := range slices.Concat(r.IPv4.Services, r.IPv4.Region.Results) {
		shown[string(res.Group)+" / "+res.Service] = res.Extended
	}
	known := map[string]bool{}
	for _, c := range extendedChecks(services.CatalogsFor("DE")) {
		name := string(c.Group) + " / " + c.Service
		known[name] = true
		extended, ok := shown[name]
		if !ok {
			t.Errorf("the demo lacks %s", name)
		} else if extended != (c.Tier == probe.TierB) {
			t.Errorf("the demo marks %s as extended = %v", name, extended)
		}
	}
	for name := range shown {
		group, _, _ := strings.Cut(name, " / ")
		if g := probe.Group(group); g != region.CDN && g != risk.DNSBL && g != risk.Mail && g != risk.Network && !known[name] {
			t.Errorf("the demo shows a check that does not exist: %s", name)
		}
	}
}
