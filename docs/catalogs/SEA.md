# SEA catalogue — Southeast Asia

[Русская версия](../ru/catalogs/SEA.md)

A port of the `SEA_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_sea.go`, tests in `region_sea_test.go`. The Hotstar and HBO Max checks are shared with the EU catalogue and described in [EU.md](EU.md).

All included checks are tier A, one request, honest User-Agent. "Verified live" means one GET on 9 November 2026 from a data centre in the US (AS396982).

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| Viu | A | `GET www.viu.com/` without following the redirect | `Location` `/ott/no-service/` → `no`; `/ott/sg/…` → `yes` with the country; otherwise `unknown` | yes: `/ott/no-service/` → `no` |
| Hotstar | A | see [EU.md](EU.md) | | yes |
| HBO Max | A | see [EU.md](EU.md) | | partly |
| B-Global (Southeast Asia) | A | `GET api.bilibili.tv/intl/gateway/web/playurl?s_locale=en_US&platform=web&ep_id=347666` | `code` 0 → `yes`; 10003003/10004001 → `no`; another code → `unknown` with the code | yes: 10004001 → `no` |
| B-Global (Thailand) | A | the same, `ep_id=10077726` (a title for Thailand only) | the same | yes: `no` |
| B-Global (Indonesia) | A | the same, `ep_id=11130043` (Indonesia only) | the same | yes: `no` |
| B-Global (Vietnam) | A | the same, `ep_id=11405745` (Vietnam only) | the same | yes: `no` |
| meWATCH | A | `GET cdn.mewatch.sg/api/items/97098/videos?…` | a numeric `code` in the response → `no`; `Stream` with 200 → `yes` | yes: `{"code":8002,…}` → `no` |

The B-Global episode identifiers and the meWATCH item identifier are public content identifiers from page addresses, not client keys, hence tier A.

## Not included

| Service (RRC function) | Reason |
|---|---|
| SonyLIV (`SonyLiv`) | a chain with a JWT from the page, see [EU.md](EU.md) |
| AIS Play (`AISPlay`) | tier C: sign-in with a hard-coded login and password (`user=…&pass=…`) and a chain of four requests (sign-in → template → metadata → stream) |
| TrueID (`trueID`) | a chain: `channelId` and `buildId` come from the page, and `buildId` is used to build Basic authorisation for the second request |
