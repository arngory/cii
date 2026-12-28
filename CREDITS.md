# Credits

[Русский](CREDITS.ru.md)

cii is written from scratch in Go, but its ideas, sets of checks and approaches come from these projects. Where pieces of logic are carried over directly, authorship is preserved as their licences require.

| Project | Licence | Role in cii |
|---|---|---|
| [lmc999/RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) | AGPL-3.0 | catalogue of regional service checks |
| [xykt/IPQuality](https://github.com/xykt/IPQuality) | AGPL-3.0 (versions before 12 December 2026; later ones are not used) | IP reputation, DNSBL, mail port probe |
| [vernette/ipregion](https://github.com/vernette/ipregion) | MIT | what GeoIP providers and services think of the region, JSON format |
| [vernette/censorcheck](https://github.com/vernette/censorcheck) | MIT | DNS, DPI and Telegram checks |
| [masonr/yet-another-bench-script](https://github.com/masonr/yet-another-bench-script) | WTFPL | set of benchmarks, iperf3 servers |
| [teddysun/across](https://github.com/teddysun/across) (bench.sh) | Apache-2.0 | format of the system and speed summary |
| [itdoginfo/russian-iperf3-servers](https://github.com/itdoginfo/russian-iperf3-servers) | — | a hint for the Russian iperf3 list |

## Data

- IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0
- IP address data powered by IPinfo (https://ipinfo.io), CC BY-SA 4.0
- This product includes GeoLite2 data created by MaxMind (https://www.maxmind.com) — only when the user downloads it with their own key
- Country names — Unicode CLDR (https://cldr.unicode.org), Unicode License v3
- Airport codes — OurAirports (https://ourairports.com), Public Domain

## Libraries

- [oschwald/maxminddb-golang](https://github.com/oschwald/maxminddb-golang) — ISC
- [go-yaml/yaml](https://github.com/go-yaml/yaml) — MIT / Apache-2.0
- [golang.org/x/net, sys, term, text](https://cs.opensource.google/go/x) — BSD-3-Clause
- the Go standard library and runtime — BSD-3-Clause

The full licence texts of everything in the binary, including Unicode License v3 for the CLDR data, are collected into `THIRD_PARTY_LICENSES.txt` at release time. The file is attached to the release and included in the deb, rpm and apk packages. To build it locally, run `go run ./tools/notices licenses THIRD_PARTY_LICENSES.txt`.
