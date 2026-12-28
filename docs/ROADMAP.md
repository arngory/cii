# Roadmap

[Русская версия](ROADMAP.ru.md)

## 1. Core — done

- [x] Network policy (deny by default, per-module rules, redirect checks), connection ledger, `--plan`, `--offline`
- [x] Transport: `-4`/`-6`, `--iface`, `--source`, `--proxy` (raw sockets forbidden with a proxy), timeouts, honest UA
- [x] Public IP detection: interfaces + configurable echo services
- [x] Offline geo and ASN: DB-IP Lite, IPinfo Lite, GeoLite2 (with the user's keys), any `.mmdb` of your own
- [x] `cii data update/status/sources`, manifest with sha256
- [x] Report: text and JSON `cii.report/v1`, masking
- [x] Cross-compilation, CI, release workflow (with optional `IPINFO_TOKEN`)

## 2. Opinions about the region (after ipregion) — done

- [x] 11 free keyless GeoIP providers + ipregistry, geoapify, GeoLite web with the user's key
- [x] RDAP with a redirect to the right RIR (country of registration)
- [x] Region from the answers of 11 tier A services (Cloudflare, Google, YouTube, Reddit, TikTok, Apple, Steam, Microsoft, Ookla, JetBrains, PlayStation)
- [x] Cloudflare and YouTube CDN sites, embedded IATA reference
- [x] Verdict with equal weight per group, list of disagreements, local databases as opinions
- [x] Embedded country names (CLDR)
- [x] Tier B (Twitch, ChatGPT, Claude, Netflix, Spotify, Disney+) behind the `--extended` flag; not verified live

## 3. Services (RegionRestrictionCheck + IPQuality + ipregion)

- [x] Shared `probe` engine for region and services: catalogue in Go structures, tiers A/B, user keys
- [x] Multi-region set: Netflix, Prime Video, Reddit, Wikipedia, 17 AI service APIs; tier B — Disney+, Spotify, YouTube Premium, DAZN
- [x] Deduplication of overlaps between RegionRestrictionCheck, IPQuality and ipregion
- [x] RegionRestrictionCheck regional catalogues: HK, TW, JP, NA, SA, EU, OC, KR, SEA, AF — one region at a time, with tests on recorded responses
- [x] Own service checks from the config (`services`): address, expected code, markers in the body, group

## 3a. Regional catalogues — done

- [x] HK, TW, JP, KR, NA, SA, EU, OC, SEA, IN, AF and Sport: ~100 checks, tiers A/B, exclusions with reasons in `docs/catalogs/`
- [x] Shared implementations for services in several catalogues, one request per run
- [x] Automatic catalogue choice by the verdict country, `--catalog`

## 4. Risks and mail (IPQuality) — done

- [x] DNSBL respecting fair-use policies: 7 zones, Spamhaus only through a non-public resolver, `127.255.255.x` stubs → unknown
- [x] Offline sets: Tor, AWS, GCP, Oracle, Cloudflare, DigitalOcean (`cii data update`)
- [x] proxycheck.io without a key; ipapi.is, AbuseIPDB, IPQS, ipdata with the user's key
- [x] Outbound port 25 probe
- [x] Address profile after IPQuality sections 1–4: country of registration and geo-consistent/discrepant, type, scores, risk factors, from answers already received
- [x] Network type from offline ASN data (PeeringDB, downloaded by the user) and Spamhaus DROP; FireHOL is not connected because of the mixed terms of the lists inside it

## 5. Censorship (censorcheck) — done

- [x] `cii censor`: 12 resolvers over UDP/DoH/DoT, DNS tampering against a DoH reference, DPI and geoblock by censorcheck lists and own files, MTProto probe of 7 Telegram DCs (compared with the original byte by byte)
- [x] With a proxy (flag or environment) raw connections are forbidden and shown as `?`, the HTTP part goes through the proxy
- [x] Port 53 interception (OpenDNS `which.opendns.com`, CHAOS `id.server` to Google), tunnel on the default route, fake-IP resolver (ideas from remnawave/geocheck)
- [x] `transport` mode: NAT type by STUN, QUIC reachability (`h3` handshake), interface and path MTU
- [x] Type of blocking: by SNI or by the `Host` header versus blocking by address, using a control request without a name
- [x] Path MTU by probes with fragmentation forbidden: raw or ping socket, black hole detected by missing notices (Linux and macOS; verified on a Linux test bench)
- [x] Path MTU on Windows over IPv4 through the system ICMP API, without administrator rights; over IPv6 the API cannot forbid fragmentation
- [x] Tests on macOS and Windows in CI
- [x] Checking path MTU on a live network under macOS (IPv4)
- [ ] Checking path MTU on a live network under Windows
- [x] Own resolver for the checks (`--dns`, `dns` in the config): DNS-over-TLS presets, own address; checks of the system resolver stay on the system one
- [x] DNS-over-HTTPS for `--dns` (`https://quad9`, `https://ADDRESS/PATH#NAME`)
- [x] DNS exit: which resolver the queries leave to the internet through (Akamai and Google whoami records), leaks in `cii analyze`
- [x] `portal` mode: OS connectivity checks against the vendors' reference answers — captive portal, rewriting proxy, TLS interception

## 6. Benchmarks (`cii bench`)

- [x] Own iperf3 client; server lists: worldwide and Russian (own, with a hint from itdoginfo)
- [x] Speed through Cloudflare
- [x] System information, disk test (O_DIRECT / F_NOCACHE / FILE_FLAG_NO_BUFFERING), CPU test
- [x] System iperf3 and fio behind the `--system` flag, if installed; otherwise an install hint for the distribution (apt, dnf, apk, pacman, opkg, zypper, pkg, brew, winget)
- [ ] Ookla Speedtest CLI is not connected: cii cannot accept its licence on the user's behalf

## 6a. Routes (`cii route`) — done

- [x] ICMP tracing with parallel TTLs, TCP connect time as a fallback, hop ASNs from the local database
- [x] Verdicts: direct, nearby, regional, transit, detour, interception, unreachable; a cache inside one's own network
- [x] Single-site targets (`distant`), effective hop latency, pauses between probes, after the first run on a real network
- [x] IPv6 tracing over ICMPv6; own targets (`--targets`, `route.targets` in the config)

## 6b. Output

- [x] `cii watch --listen` — metrics of the latest run over HTTP for Prometheus
- [x] bash/zsh/fish completion and a man page from the commands' own flag sets (`cii completion`, `cii man`)
- [x] `--demo` on invented data, `--svg` — the final screen as a picture, `--html` — as a page
- [x] Address detection by majority vote of echo services, disagreements are shown
- [x] Mode menu when run without parameters, and mode numbers on the command line (`cii 2m`)
- [x] Choice of check groups: `--only`, `--skip`, the `checks` section in the config, a menu item, `cii groups`
- [x] `cii show` — a past run again, `cii analyze` — conclusions from a run as a separate command, `cii stats` — which checks did not always answer
- [x] Homebrew formula and Scoop manifest in the repository, updated by the release workflow
- [x] `cii compare` — reports from different machines side by side; `cii watch` — repeated checks and a list of changes; Prometheus metrics (`--prom`, `--prom-file`)
- [x] `ghcr.io/arngory/cii` image from the release workflow

## 7. Maintenance

- [x] Comparison with the example projects: a log with commits and decisions is in [UPSTREAM_AUDIT.md](UPSTREAM_AUDIT.md); the latest is of 23 December 2026, repeat before a release
- [x] Builds for routers: measured — 9.7 MB for mipsle, of which the benchmark and censorship take ~3%, a separate build is not needed; advice in the documentation
- [x] deb/rpm/apk packages, descriptions for Homebrew, Scoop and AUR, build provenance attestation in the release
