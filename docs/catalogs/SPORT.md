# SPORT catalogue — sport

[Русская версия](../ru/catalogs/SPORT.md)

A port of the `Sport_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_sport.go`, tests in `region_sport_test.go`, tier B identifiers in `internal/clientids/region_eoss.go`. The catalogue has no list of countries: it is chosen explicitly. NBA TV and Setanta Sports are checks shared with the OC and EU catalogues.

"Verified live" means one GET on 9 November 2026 from a data centre in the US (AS396982) with the UA `cii/…`, tier A only.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| NBA TV | A | `GET www.nba.com/watch/` | see [OC.md](OC.md) | partly: Akamai 403 → `ipblock` |
| Fubo TV | A | `GET api.fubo.tv/v3/location` | `NO_SERVICE_IN_COUNTRY` → `no`; `"network_allowed":false` → `ipblock`; `"network_allowed":true` → `yes`; the country is `country_code2`. RRC sends `Origin`/`Referer` `www.fubo.tv`, but the endpoint answers without them too, hence tier A | yes: `yes (US)` |
| Setanta Sports | B | see [EU.md](EU.md) | | no |

## Not included

| Service (RRC function) | Reason |
|---|---|
| DAZN (`Dazn`) | already in the multi-region set (`DAZN`, tier B) |
| Star+ | only a label in RRC's list, the function is not called; the service was merged into Disney+ |
| ESPN+ (`ESPNPlus`) | tier C: the device token of someone else's session and the request body from RRC's remote `cookies` file, plus the chain token → refresh_token → GraphQL |
| Mola TV (`MolaTV`) | `mola.tv` no longer resolves in DNS: the service is closed |
| Optus Sport (`OptusSports`) | an account-checking endpoint with someone else's e-mail, see [OC.md](OC.md) |
| beIN Sports Connect (`BeinConnect`) | the endpoint has changed: `GET …/proxy/availableOffers` from the US returns 200 `{"error":{"code":-11,"message":"Method not supported"}}`, while RRC's logic relies on 500 (= yes) and 451 (= no); it cannot be reproduced |
| Eurosport RO (`EurosportRO`) | a chain: the anonymous token from the first response is passed to the second request (`playback/v2/videoPlaybackInfo`) |
