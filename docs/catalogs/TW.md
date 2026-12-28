# TW catalogue — Taiwan

[Русская версия](../ru/catalogs/TW.md)

A port of the `TW_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_tw.go`, tests in `region_tw_test.go`, tier B identifiers in `internal/clientids/region_jkht.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md); common porting conventions (honest UA, `NoRedirect` instead of the final URL, `unknown` instead of "yes" without a sign) are in [JP.md](JP.md).

"Verified live" means one GET on 9 November 2026 from a data centre in the US with the UA `cii/…`, tier A only. There were no live requests for tier B (except a reference GET to 4GTV without headers, see below).

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| KKTV | A | `GET api.kktv.me/v3/ipcheck` | `data.is_allowed` true → `yes`, false → `no`; the country comes from `data.country`; without `is_allowed`, TW → `yes`, another → `no` (as in RRC) | yes: `US`, `is_allowed: false` → `no (US)` |
| LiTV | B | `POST www.litv.tv/api/get-urls-no-auth` with the web player's JSON (`AssetId`, a random `puid` on every run) and `Origin`/`Referer` `www.litv.tv` | `AssetURLs` → `yes`; code 42000087 → `no`; 42000075 ("episode not found", the geo check passed) → `yes` | no |
| MyVideo | A | `GET www.myvideo.net.tw/login.do` without following the redirect | `Location` with `serviceAreaBlock` → `no`; 403 → `no`; 200 → `yes`; another redirect → `unknown` | yes: `serviceAreaBlock.do` → `no` |
| 4GTV | B | `GET api2.4gtv.tv/Web/IsTaiwanArea` with `Origin`/`Referer` `www.4gtv.tv` | `Data` `Y` → `yes`, `N` → `no` | no. For reference: a GET without `Origin` from the US gives 403 with an error page, hence tier B |
| LINE TV | B | `GET www.linetv.tw/api/part/11829/eps/1/part?appId=…` | `countryCode` 228 → `yes`; another number → `no`; none → `unknown`. RRC downloads the home page and `main-*.js` (~2 MB) every time for `appId`; cii keeps `appId` in `clientids` (taken on 9 November 2026 from the public `main-dbbbf7a8-prod.js`) and makes one request | no |
| Hami Video | A | `GET hamivideo.hinet.net/api/play.do?id=OTT_VOD_0000249064&freeProduct=1` | `code` `06001-107` → `yes`, `06001-106` → `no` | yes: `06001-106` → `no` |
| CatchPlay+ | B | `GET sunapi.catchplay.com/geo` with the web client's `Authorization: Basic` | `code` `0` → `yes`, `100016` → `no` | no |
| HBO Max | A | shared check (`internal/services/shared.go`), `GET www.hbomax.com/` | see [EU.md](EU.md) | yes: Akamai 403 (honest UA) |
| Bilibili TW | A | `GET api.bilibili.com/pgc/player/web/playurl?avid=50762638&cid=100279344&ep_id=268176&…` | `code` 0 → `yes`, -10403 → `no` | yes: -10403 → `no` |

## Excluded

| Service (RRC) | Reason |
|---|---|
| Bahamut Anime | see [HK.md](HK.md): three requests with a cookie session, the home page answers an honest UA with 403 |
| SonyLiv | see [HK.md](HK.md): a chain of three requests with a JWT, the page is cached on the CDN with another visitor's data |
