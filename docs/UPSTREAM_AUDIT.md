# Audit of the example projects

[Русская версия](ru/UPSTREAM_AUDIT.md)

The first audit was in November 2026, the latest comparison on 23 December 2026 (see the [comparison log](#comparison-log)). The code of these projects is **neither called nor downloaded** by cii. Ideas, check logic and formats are taken and rewritten in Go; where fragments are carried over directly, authorship is preserved (see [CREDITS.md](../CREDITS.md)).

## lmc999/RegionRestrictionCheck — AGPL-3.0

| Finding | Where | Decision in cii |
|---|---|---|
| Run counter on `*.workers.dev` | `check.sh:476` | not carried over |
| `cookies` and IATA references are downloaded from GitHub on every run | `check.sh:482-484` | references are embedded, cookies with tokens are not used |
| Advertising scripts through `bash <(curl …)` | `check.sh:5959-5981` | not carried over |
| A closed binary `ins` is downloaded and run | `check.sh:3683` | not carried over |
| shc-obfuscated `binary/Hulu*.sh.x` | `binary/` | not used |
| Login and password of someone else's Hulu account | `check.sh:1429` | tier C, excluded |
| ~140 check functions by region | the whole file | main source of the `services` catalogue (tiers A/B) |

## xykt/IPQuality — AGPL-3.0 until 12 December 2026, then XYCS-1.0

On 12 December 2026, starting with commit `4d535ad`, the project moved from AGPL-3.0 to its own XYCS-1.0 licence. It forbids distributing derivative works under the AGPL (clause 3.2b) and requires showing sponsors' advertising (clause 5) and sending a run counter to the author (clause 6). This is incompatible with both cii's licence and its network policy. The last version anything may be carried over from is therefore `7eb9bd0` of 9 December 2026. No code, lists or texts are taken from later versions; everything that entered cii earlier was received under AGPL-3.0.

| Finding | Where | Decision in cii |
|---|---|---|
| Risk databases are queried through the author's proxy `ipinfo.check.place` | `ip.sh:706-1188` | only direct requests with the user's key, or offline data |
| Counter `hits.xykt.de` | `ip.sh:378` | not carried over |
| The report is uploaded to `upload.check.place` (unless `-p` is given) | `ip.sh:2601` | not carried over |
| The DNSBL list is downloaded from GitHub or jsdelivr | `ip.sh:1783` | the list is embedded, queries respect fair-use policies |
| Port 25 probe through `nc` to smtp.mailgun.org | `ip.sh:1756` | own implementation, the target address is configurable |

## vernette/ipregion — MIT

| Finding | Where | Decision in cii |
|---|---|---|
| Other people's ipregistry, geoapify and air-port-codes keys are built in | `ipregion.sh:268-327` | tier C, excluded |
| MaxMind demo token from the demo page | `ipregion.sh:2025-2040` | excluded; GeoLite2 only with the user's key |
| `demo.ip-api.com` | `ipregion.sh:281` | excluded |
| CLDR reference from jsdelivr on every run | `ipregion.sh:353` | embedded |
| Debug log to x0.at or catbox (with confirmation) | `ipregion.sh:1704-1738` | not carried over |
| JSON schema v2, tests with a substituted curl | `schema/`, `tests/` | a model for the report format and fixture-based tests |

## vernette/censorcheck — MIT

Clean: it contacts only the domains being checked, resolvers and Telegram data centres. The basis of the `censor` module.

## masonr/yet-another-bench-script — WTFPL

| Finding | Decision in cii |
|---|---|
| Geekbench uploads results to browser.geekbench.com by itself | excluded |
| fio and iperf3 are downloaded as binaries from the author's GitHub releases | own implementations; system fio/iperf3 behind a flag, if already installed |
| `-s URL` sends JSON with the results to the given address | not carried over |
| List of public iperf3 servers | an idea for `bench`, own list |

## teddysun/across (bench.sh, unixbench.sh) — Apache-2.0

| Finding | Decision in cii |
|---|---|
| Ookla speedtest CLI is downloaded from install.speedtest.net or from the author's mirror `dl.lamp.sh` with `--no-check-certificate` | neither downloaded nor called: cii cannot accept the licence on the user's behalf; speed is measured through Cloudflare and iperf3 |
| `--accept-license --accept-gdpr` is passed automatically | not carried over |
| UnixBench is built from an archive on `dl.lamp.sh` | excluded, replaced by an own CPU test |
| `ipinfo.io` over HTTP | not used |

## itdoginfo/russian-iperf3-servers — no licence

The repository has no licence, so neither the code nor the list is copied. The list of iperf3 servers in cii is put together independently from operators' public data; the itdoginfo list serves as a hint about where to look.

## Comparison log

### 23 December 2026

| Project | Latest commit | Licence |
|---|---|---|
| vernette/ipregion | `2d8f047`, 3 December 2026 | MIT |
| vernette/censorcheck | `b8a14de`, 22 October 2026 | MIT |
| xykt/IPQuality | `a859d1a`, 12 December 2026 | XYCS-1.0 since `4d535ad` |
| lmc999/RegionRestrictionCheck | `b6d4a6f`, 8 December 2025 | AGPL-3.0 |

Changes since November 2026 were reviewed; for RegionRestrictionCheck, since September 2025.

| Change | State in cii |
|---|---|
| ipregion: Reddit country from the `not-found` page, a 403 answer means the address is blocked | already so |
| ipregion: YouTube Premium by the purchase button in the innertube answer | already so; the text "Premium is not available" is recognised too |
| ipregion: Claude country from `api/bootstrap` | already there (`--extended`) |
| ipregion: the ip2location.com check through a token from the page was removed | stays in cii at tier B by decision of the project owner: only with `--extended` and only for one's own address; ipregion gives no reason for the removal |
| ipregion: the Gemini API country list moved to `aistudio.google.com` | not relevant: the Gemini API is checked by a request with the user's key |
| ipregion: YouTube advertising by the viewer's language | not carried over: this is not a property of the address, the answer changes from load to load |
| ipregion: repeating a request after a quick error | not carried over: the result is shown as is |
| IPQuality: IPQS removed, ipwhois.io used instead through a site demo with someone else's `Referer` | not carried over: tier C; cii asks `ipwho.is` for the country directly |
| IPQuality: a second Reddit request posing as Chrome, result "Limited" | not carried over: User-Agent spoofing |
| censorcheck: domain lists, resolvers and Telegram data centres | no changes |
| RegionRestrictionCheck: Netflix region from the `id` next to `countryName` | already so: `requestCountry.id` is used |
