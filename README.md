# cii

[Русский](README.ru.md)

[![release](https://img.shields.io/github/v/release/arngory/cii)](https://github.com/arngory/cii/releases/latest)
[![ci](https://github.com/arngory/cii/actions/workflows/ci.yml/badge.svg)](https://github.com/arngory/cii/actions/workflows/ci.yml)
[![license](https://img.shields.io/github/license/arngory/cii)](LICENSE)

**cii — complete information about current IP.** Websites judge you by your IP address: they pick the country, ask for a captcha, or refuse to open. cii shows what they see and why something does not work. It is one static binary for Linux, macOS and Windows.

- **New VPS:** is the address clean, which country do services take it for, how fast are the disk, the CPU and the network
- **VPN or proxy:** what the exit really looks like, whether DNS leaks, which streaming and AI services open
- **A site does not open:** DNS tampering, DPI, geoblocking or a bad address
- **Slow link:** where the traffic goes, what MTU the path carries, whether QUIC and UDP get through

<picture>
  <source media="(max-width: 700px)" srcset="docs/img/demo-en-narrow.svg">
  <img src="docs/img/demo-en.svg" alt="A sample cii report on invented data" width="1023">
</picture>

## Run

Linux and macOS:

```bash
curl -fsSLo cii "https://github.com/arngory/cii/releases/latest/download/cii-$(uname -s | tr A-Z a-z)-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/;s/armv7l/arm-7/;s/i[3-6]86/386/')" && chmod +x cii && ./cii
```

Windows (PowerShell):

```powershell
iwr https://github.com/arngory/cii/releases/latest/download/cii-windows-amd64.exe -OutFile cii.exe; .\cii.exe
```

Without arguments cii shows a menu of modes; a number or flags can be appended right away: `./cii 2m`. Homebrew, Scoop, Docker, packages and signature verification are in [docs/INSTALL.md](docs/INSTALL.md).

## What it checks

| Area | What is inside | Details |
|---|---|---|
| IP quality | address type, risk scores, proxy, VPN, Tor, hosting, blocklists, mail | [RISK_CHECKS](docs/RISK_CHECKS.md) |
| Region | country by GeoIP databases and as platforms see it, CDN nodes | [REGION_CHECKS](docs/REGION_CHECKS.md) |
| Services | streaming, AI, sites; regional catalogues | [SERVICE_CHECKS](docs/SERVICE_CHECKS.md) |
| Censorship | DNS, port 53 interception, DPI, geoblocking, Telegram, captive portal | [CENSOR_CHECKS](docs/CENSOR_CHECKS.md) |
| Routes | paths to major networks: direct, transit, detour | [ROUTE](docs/ROUTE.md) |
| Benchmark | system, disk, CPU, speed, iperf3 | [BENCH](docs/BENCH.md) |

cii only contacts destinations it declared up front (`cii --plan` prints all of them), sends nothing anywhere and uses no one else's keys: [network policy](docs/NETWORK_POLICY.md).

## Documentation

- [Usage](docs/USAGE.md): menu, commands, flags, log, `--mask`
- [Installation](docs/INSTALL.md) and [configuration](docs/CONFIG.md)
- [Offline databases and data licences](docs/DATA_SOURCES.md)
- For developers: [architecture](docs/ARCHITECTURE.md), [build and releases](docs/DEVELOPMENT.md), [roadmap](docs/ROADMAP.md), [credits](CREDITS.md)

## Licence

[AGPL-3.0](LICENSE). DB-IP data is CC BY 4.0, IPinfo Lite is CC BY-SA 4.0.
