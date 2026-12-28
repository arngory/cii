# IN catalogue — India

[Русская версия](../ru/catalogs/IN.md)

A port of the `IN_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_in.go` (Hotstar and NBA TV are shared checks from `shared.go`), tests in `region_in_test.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md); porting principles are in [NA.md](NA.md).

"Verified live" means one GET on 9 November 2026 from a data centre in the US with the UA `cii/…`, tier A only. Responses from India were not observed.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| Hotstar | A | `GET www.hotstar.com/` without following the redirect | 403/475 → `no`; the country comes from the `geo=` cookie; US → `no`; matches the region in `Location` (`/in`) → `yes`; `geo=IN` and a redirect to `jiohotstar.com` → `yes` (the service merged with JioCinema into JioHotstar; this path was added in cii and was not observed); otherwise `unknown` | from the US: `no (US)` |
| MX Player | A | `GET www.mxplayer.in/` | "403 ERROR"/"not available in your" → `no`; 200 with a `Set-Cookie` header → `yes` (RRC's sign); otherwise `unknown` | yes: "We are currently not available in your region" → `no` |
| NBA TV | B | `GET www.nba.com/watch/` with a browser User-Agent | "Service is not available in your region" → `no`; 200 with the word NBA → `yes` | partly: honest UA → Akamai 403 → `error`; the reason for tier B is in [NA.md](NA.md) |
| Zee5 | A | `GET www.zee5.com/` with an honest UA | 200 and a country in `country=` (cookie or page) → `yes` with the country; otherwise `unknown`/`error`. As in RRC, "no" is never concluded: Zee5 works in most countries | partly: Akamai 403 from a data centre → `error` |

Zee5 stays in tier A with an honest User-Agent: the policy does not allow spoofing the UA to get around Akamai, so the result from a data centre will be `error`.

## Not included

| Service (RRC function) | Reason |
|---|---|
| SonyLIV (`SonyLiv`) | a chain of three requests with a JWT from the page; the page contains the geodata of the rendering server, not of the client (details in [NA.md](NA.md)) |
| JioCinema (`JioCinema`) | in February 2025 the service merged with Disney+ Hotstar into JioHotstar (covered by the Hotstar check); `www.jiocinema.com` serves an empty SPA shell. RRC's check also uses the site's `Origin`/`Referer` and a CORS preflight `OPTIONS` |
