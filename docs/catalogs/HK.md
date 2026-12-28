# HK catalogue — Hong Kong and Macao

[Русская версия](../ru/catalogs/HK.md)

A port of the `HK_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_hk.go`, tests in `region_hk_test.go`, tier B identifiers in `internal/clientids/region_jkht.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md); common porting conventions (honest UA, `NoRedirect` instead of the final URL, `unknown` instead of "yes" without a sign) are in [JP.md](JP.md).

"Verified live" means one GET on 9 November 2026 from a data centre in the US with the UA `cii/…`, tier A only. There were no live requests for tier B.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| Now E | B | `POST webtvapi.nowe.com/16/1/getVodURL` with the web player's JSON (`deviceId`, `callerReferenceNo`, `trackId`, `sessionId`) and `Origin`/`Referer` `www.nowe.com` | `OTTAPI_ResponseCode` `SUCCESS` → `yes`, `GEO_CHECK_FAIL` → `no`; another code → `unknown` | no |
| Viu | A | `GET www.viu.com/` without following the redirect | `Location` `/ott/no-service` → `no`; `/ott/<country code>` → `yes` with the country; otherwise `unknown` | yes: `/ott/no-service/` → `no` |
| Viu.TV | B | `POST api.viu.now.com/p8/3/getLiveURL` with the Android web client's JSON (`deviceId`, channel 099) | `responseCode` `SUCCESS` → `yes`, `GEO_CHECK_FAIL` → `no` | no |
| myTV SUPER | A | `GET www.mytvsuper.com/api/auth/getSession/self/` | `country_code` HK → `yes (HK)`; another country → `no` with the country; no country → `unknown` | yes: `US` → `no (US)` |
| HBO Max | A | shared check (`internal/services/shared.go`), `GET www.hbomax.com/` | see [EU.md](EU.md); Akamai 403 → `ipblock` | yes: Akamai 403 (honest UA) |
| Bilibili HK/MO/TW | A | `GET api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&ep_id=183799&…` | `code` 0 → `yes`, -10403 → `no`; another code → `unknown`. RRC's random `session` is not sent | yes: -10403 → `no` |

## Excluded

| Service (RRC) | Reason |
|---|---|
| SonyLiv | RRC makes three requests: home page → JWT `securityToken` → `ULD` API (country) → playback check; the engine does not pass values between requests. It cannot be reduced to one page: the page is cached on the CDN, and the live response contained another visitor's country, state and IP |
| Bahamut Anime | three requests with a cookie session (`getdeviceid` → `token.php` with `deviceid` → home page for `data-geo`); the `ani.gamer.com.tw` home page answers an honest UA with 403 "系統異常回報". The test environment refused a repeat with a browser UA as bypassing anti-bot protection |
