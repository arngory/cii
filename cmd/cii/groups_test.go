package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/cii/internal/config"
	"github.com/arngory/cii/internal/services"
)

func TestGroups(t *testing.T) {
	const defaults = "ip region streaming ai web catalogs custom reputation dnsbl mail network censor-dns censor-telegram censor-portal censor-transport"
	for name, tc := range map[string]struct {
		f     ipFlags
		c     common
		cfg   config.Checks
		exits int
		want  string
	}{
		"default":            {want: defaults},
		"extended":           {c: common{extended: true}, want: defaults + " censor-dpi censor-geoblock"},
		"quick":              {c: common{quick: true}, want: "ip"},
		"quick beats config": {c: common{quick: true}, cfg: config.Checks{Only: []string{"ai"}}, want: "ip"},
		"quick with bench":   {c: common{quick: true}, f: ipFlags{bench: true}, want: "ip bench"},
		"no risk, no censor": {c: common{noRisk: true}, f: ipFlags{noCensor: true}, want: "ip region streaming ai web catalogs custom"},
		"only ip":            {f: ipFlags{only: groupList{"ip"}}, want: "ip"},
		"only streaming":     {f: ipFlags{only: groupList{"Streaming"}}, want: "ip streaming"},
		"only censor":        {f: ipFlags{only: groupList{"censor"}}, want: "ip censor-dns censor-telegram censor-portal censor-transport"},
		"one censor mode":    {f: ipFlags{only: groupList{"censor-dpi"}}, want: "ip censor-dpi"},
		"alias minus member": {f: ipFlags{only: groupList{"risk"}, skip: groupList{"mail"}}, want: "ip reputation dnsbl network"},
		"catalogs by region": {c: common{catalog: "auto"}, f: ipFlags{only: groupList{"catalogs"}}, want: "ip region catalogs"},
		"catalogs by code":   {c: common{catalog: "JP"}, f: ipFlags{only: groupList{"catalogs"}}, want: "ip catalogs"},
		"catalogs, no region": {c: common{catalog: "auto"}, f: ipFlags{only: groupList{"catalogs"}, skip: groupList{"region"}},
			want: "ip catalogs"},
		"config":              {cfg: config.Checks{Only: []string{"services"}, Skip: []string{"custom"}}, want: "ip streaming ai web catalogs"},
		"config and skip":     {cfg: config.Checks{Only: []string{"ai", "web"}}, f: ipFlags{skip: groupList{"web"}}, want: "ip ai"},
		"flag beats config":   {cfg: config.Checks{Only: []string{"ai"}, Skip: []string{"web"}}, f: ipFlags{only: groupList{"web"}}, want: "ip web"},
		"offline":             {c: common{offline: true}, want: "ip network"},
		"offline with config": {c: common{offline: true}, cfg: config.Checks{Only: []string{"route", "network"}}, want: "ip network"},
		"several exits":       {exits: 2, want: "ip region streaming ai web catalogs custom reputation dnsbl mail network"},
	} {
		got, err := tc.f.groups(&tc.c, tc.cfg, max(tc.exits, 1))
		if err != nil || strings.Join(got.names(), " ") != tc.want {
			t.Errorf("%s: %v, %v; want %s", name, got.names(), err, tc.want)
		}
	}
	for name, tc := range map[string]struct {
		f     ipFlags
		c     common
		cfg   config.Checks
		exits int
	}{
		"unknown":           {f: ipFlags{only: groupList{"streams"}}},
		"unknown in config": {cfg: config.Checks{Skip: []string{"streams"}}},
		"skip ip":           {f: ipFlags{skip: groupList{"ip"}}},
		"nothing left":      {f: ipFlags{only: groupList{"censor"}, noCensor: true}},
		"quick and only":    {f: ipFlags{only: groupList{"ai"}}, c: common{quick: true}},
		"quick, extended":   {c: common{quick: true, extended: true}},
		"offline and only":  {f: ipFlags{only: groupList{"ai"}}, c: common{offline: true}},
		"offline and route": {f: ipFlags{route: true}, c: common{offline: true}},
		"exits and censor":  {f: ipFlags{only: groupList{"censor"}}, exits: 2},
		"exits and bench":   {f: ipFlags{bench: true}, exits: 2},
	} {
		if got, err := tc.f.groups(&tc.c, tc.cfg, max(tc.exits, 1)); err == nil {
			t.Errorf("%s: accepted as %v", name, got.names())
		}
	}
	if _, err := (&ipFlags{route: true}).groups(&common{offline: true}, config.Checks{}, 1); err == nil || !strings.HasPrefix(err.Error(), "route:") {
		t.Errorf("--offline --route = %v", err)
	}
	for _, ch := range services.Select(config.Keys{}, true) {
		if !slices.Contains(groupNames(), string(ch.Group)) {
			t.Errorf("%s belongs to %q, which is not a group", ch.Service, ch.Group)
		}
	}
}

func planOf(t *testing.T, args ...string) string {
	t.Helper()
	t.Setenv("CII_CONFIG_DIR", t.TempDir())
	t.Setenv("CII_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	old := os.Stdout
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wr
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(rd)
		done <- string(b)
	}()
	err = run(context.Background(), append([]string{"ip", "--plan"}, args...))
	wr.Close()
	os.Stdout = old
	out := <-done
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out
}

func TestPlanFollowsGroups(t *testing.T) {
	base := planOf(t, "--only", "ip")
	if quick := planOf(t, "--quick"); quick != base {
		t.Errorf("--quick and --only ip differ:\n%s\n%s", quick, base)
	}
	for group, want := range map[string]string{"streaming": "netflix", "dnsbl": "DNSBL", "mail": "SMTP", "network": "PTR", "censor-telegram": "Telegram"} {
		if strings.Contains(base, want) {
			t.Errorf("--only ip plans %s", want)
		}
		if out := planOf(t, "--only", group); !strings.Contains(out, want) {
			t.Errorf("--only %s does not plan %s", group, want)
		}
		if out := planOf(t, "--skip", group); strings.Contains(out, want) {
			t.Errorf("--skip %s still plans %s", group, want)
		}
	}
}

func TestGroupArgs(t *testing.T) {
	got, err := groupArgs(" ai, streaming ", []string{"--mask"})
	if err != nil || strings.Join(got, " ") != "ip --only ai,streaming --mask" {
		t.Errorf("groupArgs = %v, %v", got, err)
	}
	if got, err := groupArgs("  ", nil); got != nil || err != nil {
		t.Errorf("empty choice = %v, %v", got, err)
	}
	if _, err := groupArgs("nope", nil); err == nil {
		t.Error("an unknown group was accepted")
	}
	if n := menuNumber("data"); menu[n-1].args[1] != "update" {
		t.Errorf("menuNumber = %d", n)
	}
	for _, lang := range []string{"en", "ru"} {
		for _, l := range groupLines(lang, 60) {
			if len([]rune(l)) > 60 {
				t.Errorf("%s: %q is wider than 60", lang, l)
			}
		}
	}
}
