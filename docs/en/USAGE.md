# Usage

[Русская версия](../USAGE.md)

## Menu

`cii` without arguments in a terminal shows the modes and waits for a number:

```
   1  Standard check        address, IP quality, region, services, reputation, censorship
   2  Extended check        standard + vendors' internal APIs, risk pages, DPI and geoblock lists
   3  Everything            extended + routes + benchmark (minutes, 1 GiB on disk)
   4  Quick                 address and local databases only
   5  Censorship only       DNS, DPI, geoblocking, Telegram, connectivity checks
   6  Routes only           paths to major networks (hops need root)
   7  Benchmark only        system, disk, CPU, speed, iperf3
   8  Show the last run     from the local log, no network
   9  Analyse the last run  conclusions from the local log, no network
  10  Update databases      DB-IP Lite and range lists from their publishers
  11  Choose what to check  any groups: streaming, AI, region, DNSBL, censorship…
```

An `m` after the number (`2m`) hides addresses and the provider. Enter alone runs the standard check, `0` exits. The number can be given as an argument right away: `cii 2m`. `cii ip` runs the standard check without the menu. When input or output is not a terminal (a script, a pipe), there is no menu and the standard check runs. In a terminal narrower than about 100 columns the menu is shown without hints, as titles only.

## Commands

| Command | What it does |
|---|---|
| `cii` | the full check: address, IP quality, region, services, reputation, censorship (DNS, Telegram, connectivity checks) |
| `cii lookup IP…` | describe given addresses from local databases, no network |
| `cii censor` | censorship only, every mode and the full grid ([CENSOR_CHECKS.md](CENSOR_CHECKS.md)) |
| `cii route` | routes only; `--targets` sets your own targets, `-6` traces over IPv6 ([ROUTE.md](ROUTE.md)) |
| `cii bench` | the benchmark only, with its own options ([BENCH.md](BENCH.md)) |
| `cii show [LOG\|JSON\|-]` | print a past run again: the latest local log by default, or a log file, a `--json` file or `-` for standard input. `--mask`, `--json`, `--debug`, `--svg` and `--lang` apply; the title names the file and when the run was taken |
| `cii analyze [LOG\|JSON\|-]` | conclusions from a finished run, checking nothing again: DNS interception and what follows from it, a stack with no route or with routes to only some networks, a DNS exit in another country (a leak), blocking and its kind (by name or by address), NAT, UDP and QUIC, altered HTTP or TLS, a tunnel, address type and risk flags, blocklists, route detours. The latest log by default; `--mask`, `--json` and `--lang` apply. The `cii` report itself stays as is, without interpretation |
| `cii stats [LOG…]` | which checks did not always answer, across all local logs: this shows a check that broke because the service changed |
| `cii diff [OLD NEW]` | what changed between two runs; without arguments, the last two logs. If the runs checked different groups, only what both checked is compared, and stderr says so |
| `cii compare A B [C…]` | reports from different machines side by side (two to six logs or JSON files): an IP quality panel per point and one service grid with a mark for each; for two points the list of differences follows. `--mask`, `--json` and `--svg` apply |
| `cii watch` | repeat the check every `--every` (30 minutes by default, no more often than 5) and print what changed: address, verdict, service access, blocking, scores. The first run shows the full report. `--count N` stops after N runs, `--prom-file` refreshes a metrics file. Takes the flags of `cii` (`--extended`, `--route`, `--mask`…); with `--mask` an address change is not visible |
| `cii data update [ID…]` | fetch offline databases from their publishers; `status` shows what is installed, `sources` what is available |
| `cii groups` | the groups of checks for `--only` and `--skip` (see [below](#groups-of-checks)) |
| `cii completion SHELL` | a completion script for `bash`, `zsh` or `fish` (see [INSTALL.md](INSTALL.md)) |
| `cii man` | the help as a man page |
| `cii version` | version |

## Flags

| Flag | Meaning |
|---|---|
| `--extended` | also tier-B checks: vendors' internal APIs, public lookup pages of risk services, DPI and geoblocking lists |
| `--route` | add path analysis |
| `--bench` | add the benchmark (minutes, 1 GiB on disk, iperf3 traffic) |
| `--only LIST`, `--skip LIST` | only these groups of checks; everything except these groups (see [below](#groups-of-checks)) |
| `--quick` | address and local databases only, same as `--only ip` |
| `--no-censor`, `--no-risk` | skip censorship; skip reputation, DNSBL and mail: same as `--skip censor` and `--skip risk` |
| `-4`, `-6` | IPv4 only or IPv6 only |
| `--dns SERVER` | the resolver for the checks instead of the system one: `quad9`, `cznic` (CZ.NIC ODVR), `cloudflare`, `google`, `adguard` over DNS-over-TLS; `https://quad9` and so on for the same preset over DNS-over-HTTPS; an address such as `192.0.2.53` for plain DNS; `tls://ADDRESS#NAME` and `https://ADDRESS[/PATH]#NAME` for your own DNS-over-TLS and DNS-over-HTTPS. The censorship checks still test the system resolver; see [CONFIG.md](CONFIG.md#dns) |
| `--proxy URL[,URL…]` | check through a proxy (`http://`, `https://`, `socks5://`); several URLs give several exits side by side |
| `--iface NAME`, `--source ADDR` | leave through this interface or local address. With `--iface` on Linux and macOS the sockets are bound to the interface itself (`SO_BINDTODEVICE`, `IP_BOUND_IF`), so traffic leaves through it even when the default route points elsewhere; this covers the ICMP tracing of `cii route` and the queries to the system resolver too, except a local stub such as `127.0.0.53`, which forwards them itself. Connections to this machine (a local proxy, `--dns 127.0.0.1`) are not bound. Where binding is not available only the interface's address is bound: cii says so on stderr and in the `Source interface` line |
| `--catalog LIST` | regional service catalogues: `auto` (by country), `all`, `none` or codes like `JP,EU` |
| `--timeout DUR` | per-request timeout, `10s` by default |
| `--offline` | no network: interface addresses and local databases |
| `--plan` | print every destination cii may contact, then exit |
| `--json` | machine-readable output following [`schema/report.schema.json`](../../schema/report.schema.json) |
| `--debug` | full tables, failure reasons and the log of every connection |
| `--mask` | hide addresses, prefixes, AS numbers and holders, PTR — for screenshots |
| `--svg FILE` | save the final screen as an SVG image |
| `--html FILE` | save the final screen as an HTML page: one file without scripts or outside resources, the text can be selected and copied |
| `--prom`, `--prom-file FILE` | print the report as Prometheus metrics instead of the screen; write them to a file (for example for the node_exporter textfile collector) |
| `--listen HOST:PORT` | `cii watch` only: serve the metrics of the latest run at `http://HOST:PORT/metrics`. The address is numeric, not a name, and only it is listened on; for access from this machine alone use `127.0.0.1`. Until the first run ends it answers 503 |
| `--demo` | show the report on invented data, no network |
| `--lang auto\|en\|ru` | screen language; `--debug` and JSON stay in English |
| `--no-color`, `--no-log` | no colours; no local log |
| `--config FILE`, `--data-dir DIR` | your config (keys, your own echo service) and database directory |

Your own keys (ipinfo, IPQS, AbuseIPDB, Gemini and others) enable extra checks — see [CONFIG.md](CONFIG.md). Everything works without them.

## Groups of checks

A normal run can be narrowed to the groups you need. The address is always detected.

```bash
cii --only streaming
```

```bash
cii --only region,censor
```

```bash
cii --skip dnsbl,mail
```

| Group | What it checks |
|---|---|
| `ip` | address and local databases; always on |
| `region` | country as GeoIP services and platforms see it, CDN nodes |
| `streaming`, `ai`, `web`, `catalogs`, `custom` | streaming, AI, sites, regional catalogs, your services from the config; all together: `services` |
| `reputation`, `dnsbl`, `mail`, `network` | address type and scores, blocklists, port 25, PTR with PeeringDB and known ranges; all together: `risk` |
| `censor-dns`, `censor-telegram`, `censor-portal`, `censor-transport`, `censor-dpi`, `censor-geoblock` | censorship modes; `censor` means the first four, or all six with `--extended` |
| `route`, `bench` | routes and the benchmark; they run only when asked for |

- `--skip` wins over `--only`: `--only risk --skip mail` checks reputation without mail.
- `--bench` and `--route` add their group to the chosen ones.
- With `--catalog auto` catalogs are chosen by country, so `--only catalogs` turns on `region` too. With `--skip region` the country comes from the local databases.
- `--plan` lists only the destinations of the chosen groups, and `cii watch` takes the same flags.
- Menu item 11 does the same. A permanent set goes into the config: [`checks`](CONFIG.md#checks).
- The JSON field `groups` records what the run covered; `cii analyze` lists what was not checked.

`cii censor`, `cii route` and `cii bench` remain separate commands with their own options and full output.

## Screen

The layout follows the window width: one column below 110 characters, two from 110, three from 200. It is designed for terminals from 50 columns and 24 rows (a 500×500 or 640×480 window): tables narrow down and long lines wrap. While checks run the screen updates in place and `◌` marks a check still in progress. If the frame is taller than the window, the bottom line says how many lines are hidden, and the full report is printed at the end. Ctrl+C shows what has arrived.

If no echo service answers over a stack, the address is taken from the interface and labelled "from the interface, unconfirmed": servers may see another address, and regional catalogs are not picked automatically from its region (the ones named in `--catalog` are still checked). A service without an address of the needed family (no AAAA record for IPv6, while the name resolves to IPv4) is `?` with the reason "the service has no IPv6 address", not an error; a name that does not exist stays an error.

Marks: `✓` yes, `✗` no, `◐` partial, `⊘` the service blocks this address, `?` no answer, `!` error, `*` an `--extended` check.

## Log and `--mask`

Every run saves the frame, the detailed report and JSON to a local log: `~/.local/state/cii/logs` on Linux, `~/Library/Logs/cii` on macOS, `%LOCALAPPDATA%\cii\logs` on Windows. Mode 0600 (on Windows the profile folder's permissions protect the file), the last 20 runs are kept, nothing is sent anywhere. `cii show`, `cii analyze`, `cii stats` and `cii diff` work from these logs.

`--mask` replaces with `•••` everything that identifies the address or network: addresses and prefixes in any form, AS numbers and holders, PTR, hop addresses, CDN node names, the names of VPNs, data centres and transit networks, the hosts of your own route targets and of your own service checks. Country, city and all check results stay. `cii show --mask` also masks a past run that was taken without `--mask`.
