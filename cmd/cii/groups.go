package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/arngory/cii/internal/config"
	"github.com/arngory/cii/internal/report"
)

const (
	groupIP     = "ip"
	censorGroup = "censor"
)

type checkGroup struct {
	name    string
	members []string
	en, ru  string
}

var checkGroups = []checkGroup{
	{groupIP, nil, "public addresses and local databases; always on", "публичные адреса и локальные базы; работает всегда"},
	{"region", nil, "country as GeoIP services and platforms see it, CDN nodes", "страна по мнению GeoIP-сервисов и платформ, узлы CDN"},
	{"services", []string{"streaming", "ai", "web", "catalogs", "custom"}, "the five groups below", "пять групп ниже"},
	{"streaming", nil, "streaming services", "стриминги"},
	{"ai", nil, "AI services", "AI-сервисы"},
	{"web", nil, "sites", "сайты"},
	{"catalogs", nil, "regional service catalogs", "региональные каталоги сервисов"},
	{"custom", nil, "your own services from the config", "свои сервисы из конфига"},
	{"risk", []string{"reputation", "dnsbl", "mail", "network"}, "the four groups below", "четыре группы ниже"},
	{"reputation", nil, "address type and risk scores", "тип адреса и оценки риска"},
	{"dnsbl", nil, "mail blocklists", "чёрные списки рассылок"},
	{"mail", nil, "outbound SMTP port 25", "исходящий SMTP, порт 25"},
	{"network", nil, "reverse DNS, PeeringDB, known ranges", "обратный DNS, PeeringDB, известные диапазоны"},
	{censorGroup, nil, "censorship: the groups below, DPI and geoblock with --extended", "цензура: группы ниже, DPI и геоблокировки с --extended"},
	{"censor-dns", nil, "DNS answers and interception", "ответы и перехват DNS"},
	{"censor-telegram", nil, "Telegram", "Telegram"},
	{"censor-portal", nil, "captive portal and connectivity", "captive-портал и проверки связи"},
	{"censor-transport", nil, "NAT, QUIC, path MTU", "NAT, QUIC, MTU пути"},
	{"censor-dpi", nil, "DPI list", "список DPI"},
	{"censor-geoblock", nil, "geoblock list", "список геоблокировок"},
	{"route", nil, "paths to major networks", "пути к крупным сетям"},
	{"bench", nil, "benchmark: disk, CPU, speed, iperf3", "бенчмарк: диск, CPU, скорость, iperf3"},
}

func groupNames() []string {
	var out []string
	for _, g := range checkGroups {
		out = append(out, g.name)
	}
	return out
}

func expandGroups(names []string, extended, removing bool) ([]string, error) {
	var out []string
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		i := slices.IndexFunc(checkGroups, func(g checkGroup) bool { return g.name == name })
		switch {
		case i < 0:
			return nil, fmt.Errorf("unknown group %q; `cii groups` lists them", name)
		case name == groupIP && removing:
			return nil, errors.New("the ip group cannot be skipped: every check needs the address")
		case name == censorGroup:
			out = append(out, "censor-dns", "censor-telegram", "censor-portal", "censor-transport")
			if extended || removing {
				out = append(out, "censor-dpi", "censor-geoblock")
			}
		case checkGroups[i].members != nil:
			out = append(out, checkGroups[i].members...)
		default:
			out = append(out, name)
		}
	}
	return out, nil
}

type groupList []string

func (l *groupList) String() string { return strings.Join(*l, ",") }

func (l *groupList) Set(s string) error {
	names := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	if len(names) == 0 {
		return errors.New("a list of groups is expected; `cii groups` lists them")
	}
	*l = append(*l, names...)
	return nil
}

type groupSet map[string]bool

func (s groupSet) add(names ...string) {
	for _, n := range names {
		s[n] = true
	}
}

func (s groupSet) drop(names ...string) {
	for _, n := range names {
		delete(s, n)
	}
}

func (s groupSet) names() []string {
	out := []string{}
	for _, g := range checkGroups {
		if s[g.name] {
			out = append(out, g.name)
		}
	}
	return out
}

func (s groupSet) censorModes() []string {
	var out []string
	for _, n := range s.names() {
		if mode, ok := strings.CutPrefix(n, censorGroup+"-"); ok {
			out = append(out, mode)
		}
	}
	return out
}

func (s groupSet) onlineOnly() []string {
	return slices.DeleteFunc(s.names(), func(n string) bool { return n == groupIP || n == "network" || n == "bench" })
}

func (f *ipFlags) groups(c *common, cfg config.Checks, exits int) (groupSet, error) {
	switch {
	case c.quick && c.extended:
		return nil, errors.New("--quick and --extended are mutually exclusive")
	case c.quick && len(f.only) > 0:
		return nil, errors.New("--quick and --only are mutually exclusive: --quick is --only ip")
	}
	only, skip := []string(f.only), slices.Clone([]string(f.skip))
	named := len(only) > 0
	switch {
	case named:
	case c.quick:
		only = []string{groupIP}
	default:
		only, skip = cfg.Only, append(skip, cfg.Skip...)
	}
	if len(only) == 0 {
		only = []string{"region", "services", "risk", censorGroup}
	}
	if c.noRisk {
		skip = append(skip, "risk")
	}
	if f.noCensor {
		skip = append(skip, censorGroup)
	}
	set := groupSet{groupIP: true}
	picked, err := expandGroups(only, c.extended, false)
	if err != nil {
		return nil, err
	}
	dropped, err := expandGroups(skip, c.extended, true)
	if err != nil {
		return nil, err
	}
	set.add(picked...)
	if f.bench {
		set.add("bench")
	}
	if f.route {
		set.add("route")
	}
	if set["catalogs"] && !slices.Contains(dropped, "catalogs") && strings.EqualFold(c.catalog, "auto") {
		set.add("region")
	}
	set.drop(dropped...)
	if online := set.onlineOnly(); c.offline {
		asked := online
		if !named {
			asked = slices.DeleteFunc(slices.Clone(online), func(n string) bool { return n != "route" || !f.route })
		}
		if len(asked) > 0 {
			return nil, fmt.Errorf("%s: needs the network; drop --offline", strings.Join(asked, ", "))
		}
		set.drop(online...)
	}
	if exits > 1 {
		single := append(set.censorNames(), "route", "bench")
		for _, n := range single {
			if set[n] && (named || n == "route" && f.route || n == "bench" && f.bench) {
				return nil, fmt.Errorf("%s: measures one path; run it without a list of proxies", n)
			}
		}
		set.drop(single...)
	}
	if named && len(set) == 1 && !slices.Contains(picked, groupIP) {
		return nil, errors.New("--only and the skipped groups leave nothing to check")
	}
	return set, nil
}

func (s groupSet) censorNames() []string {
	return slices.DeleteFunc(s.names(), func(n string) bool { return !strings.HasPrefix(n, censorGroup+"-") })
}

func groupLines(lang string, width int) []string {
	var out []string
	for _, g := range checkGroups {
		text := g.en
		if lang == "ru" {
			text = g.ru
		}
		indent := "  "
		if strings.HasPrefix(g.name, censorGroup+"-") || slices.ContainsFunc(checkGroups, func(p checkGroup) bool { return slices.Contains(p.members, g.name) }) {
			indent = "    "
		}
		for i, l := range wrapWords(text, max(width-22, 20)) {
			head := ""
			if i == 0 {
				head = indent + g.name
			}
			out = append(out, fmt.Sprintf("%-21s %s", head, l))
		}
	}
	return out
}

func cmdGroups(args []string) error {
	var c common
	fs := flag.NewFlagSet("cii groups", flag.ContinueOnError)
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	for _, l := range groupLines(c.language(), terminalWidth()) {
		fmt.Println(l)
	}
	return nil
}

func noteGroups(a, b *report.Report, lang string) {
	if !report.SameGroups(a, b) {
		fmt.Fprintln(os.Stderr, "cii: "+report.Translate(lang, "the runs checked different groups: only what both checked is compared"))
	}
}

func groupArgs(line string, flags []string) ([]string, error) {
	var list groupList
	if strings.TrimSpace(line) == "" {
		return nil, nil
	}
	if err := list.Set(line); err != nil {
		return nil, err
	}
	if _, err := expandGroups(list, false, false); err != nil {
		return nil, err
	}
	return append([]string{"ip", "--only", list.String()}, flags...), nil
}
