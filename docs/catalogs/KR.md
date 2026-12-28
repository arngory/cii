# KR catalogue — Korea

[Русская версия](../ru/catalogs/KR.md)

A port of the `KR_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_kr.go`, tests in `region_kr_test.go`, tier B identifiers in `internal/clientids/region_jkht.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md); common porting conventions (honest UA, `NoRedirect` instead of the final URL, `unknown` instead of "yes" without a sign) are in [JP.md](JP.md).

"Verified live" means one GET on 9 November 2026 from a data centre in the US with the UA `cii/…`, tier A only. There were no live requests for tier B: the logic is taken from RRC and pinned by tests on synthetic responses.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| Wavve | B | `GET apis.wavve.com/fz/streaming?…` with the web client's `apikey` | 200 → `yes`; 403/550 → `no` | no |
| TVING | B | `GET api.tving.com/v2a/media/stream/info` with the web client's `apiKey` | "available in South Korea" → `no`; `vod_type` → `yes` | no |
| WATCHA | A | `GET watcha.com/` (a redirect within the domain to `/ko/browse/all`) | 200 → `yes`, 451 → `no` | yes: 200 → `yes` (the service opens from the US) |
| Coupang Play | A | `GET www.coupangplay.com/` without following the redirect | `Location` with `not-available` → `no`; 403 → `no` (as in RRC); 200 → `yes`; another redirect → `unknown` | yes: Akamai 403 "Access Denied" → `no` |
| SPOTV NOW | B | `GET edge.api.brightcove.com/playback/v1/accounts/5764318566001/videos/6349973203112` with the web player's `policyKey` in `Accept` and `Origin`/`Referer` `www.spotvnow.co.kr` | `error_subcode` `CLIENT_GEO` → `no`; 200 without an error → `yes`; another code → `unknown`/`error` | no |
| KBS Domestic | A | `GET vod.kbs.co.kr/index.html?…` | `Domestic` in the `ipck` object on the page: true → `yes`, false → `no` | yes: `Domestic: false` → `no` |

## Excluded

| Service (RRC) | Reason |
|---|---|
| Naver TV | tier C: the request is signed with HMAC-SHA1 using a key extracted from the web client's JS and a timestamp; this forges the client's signature, which means bypassing API protection rather than using a public client ID |
| Afreeca TV | the service was renamed SOOP; `vod.afreecatv.com` resets the connection, `vod.sooplive.co.kr` redirects to the global `vod.sooplive.com`, where the page opens; RRC's marker (`document.location.href='https://vod.afreecatv.com'`) no longer appears, and no reliable sign of the region was found |
