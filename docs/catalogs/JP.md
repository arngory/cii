# JP catalogue — Japan

[Русская версия](../ru/catalogs/JP.md)

A port of the `JP_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_jp.go`, tests in `region_jp_test.go`, tier B identifiers in `internal/clientids/region_jkht.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md). The shared `jkht*` helpers (evaluation by response code, by markers, by a code in JSON, by `Location`) are in `region_jp.go` and are also used by the KR, HK and TW catalogues.

One check is one request. The User-Agent is honest (`cii/…`); RRC's browser UA, `sec-ch-*` and other browser headers were not carried over. The exception is two tier B games whose API only answers the app's UA (see the table). Where RRC looks at the final address after redirects, cii requests the page without following the redirect (`NoRedirect`) and reads `Location`: the engine does not expose the final URL, and the network policy would block a move to another domain anyway. Any response without the expected sign gives `unknown`, an HTTP error without a sign gives `error`; "yes" is never given without a positive sign.

"Verified live" means one GET on 9 November 2026 from a data centre in the US with the UA `cii/…`; only tier A requests were verified this way (plus one GET without headers to Telasa, to determine its tier). There were no live requests for tier B: the logic is taken from RRC and pinned by tests on synthetic responses. Only the "no" branch can be verified from the US; the "yes" branch follows RRC everywhere.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| DMM TV | B | `POST api.beacon.dmm.com/v1/streaming/start` with the web player's JSON (`player_name: dmmtv_browser`, `content_id`) | `FOREIGN` → `no`; `UNAUTHORIZED` (the geo check passed, sign-in needed) → `yes` | no |
| ABEMA | A | `GET api.abema.io/v1/ip/check?device=android` | `isoCountryCode` JP → `yes (JP)`; another country → `partial` ("overseas only", "Oversea Only" in RRC); no country → `unknown`. RRC sends an Android UA, an honest UA gets the same answer | yes: `US` → `partial` |
| Niconico | A | `GET www.nicovideo.jp/watch/so23017073` | in the page's `server-response`: `code` OK → `yes`; `reasonCode` `DOMESTIC_VIDEO` or the text "同じ地域" → `no`. RRC's marker "同じ地域" no longer appears on the page, the sign is taken from a live response. The second part of RRC (finding and opening an official broadcast, two more requests) was not carried over | yes: `FORBIDDEN`/`DOMESTIC_VIDEO` → `no` |
| Telasa | B | `GET api-videopass-anon.kddi-video.com/v1/playback/system_status` with `X-Device-ID` | `IPLocationNotAllowed` → `no`; `status.type` OK → `yes`. Without `X-Device-ID` the API answers 400 `InvalidDeviceID` (verified), hence tier B | only without the header: 400 |
| U-NEXT | B | `POST cc.unext.jp` — the web client's GraphQL `cosmo_getPlaylistUrl` | `resultStatus` 200/475 → `yes`, 467 → `no`. The set of requested fields is reduced to `resultStatus` and `result` | no |
| Hulu Japan | A | `GET id.hulu.jp/` without following the redirect | `Location` with `restrict` → `no`; 403 → `no`; 200 → `yes`; another redirect → `unknown` | yes: Akamai 403 → `no` |
| Lemino | B | `POST if.lemino.docomo.ne.jp/v1/user/delivery/watch/ready` with the web client's `X-Service-Token`, `X-Trace-Id`, `Origin`/`Referer` and the JSON of a playback request | 200 → `yes`, 403 → `no` | no |
| AnimeFesta | B | `GET api-animefesta.iowl.jp/v1/titles/1560` with `Anime-User-Tracking-Id`, `Origin`/`Referer` | 200 → `yes`, 403 → `no` | no (B). For reference: a GET without headers from the US gives 403 |
| d Anime Store | A | `GET animestore.docomo.ne.jp/animestore/reg_pc` | the page "海外からのアクセス" / `overseas_warn` → `no`; 200 with the words "dアニメストア" → `yes`. RRC requires `UnsafeLegacyServerConnect` in OpenSSL for this host; the live request worked without it | yes: `no` |
| FOD | A | `GET geocontrol1.stream.ne.jp/fod-geo/check.xml` | `<FLAG TYPE="true">` → `yes`, `false` → `no` | yes: `no` |
| Radiko | A | `GET radiko.jp/area` | `class="OUT"` → `no`; `class="JP…"` → `yes (JP)`; the area name goes to `Detail` | yes: `OUT` → `no` |
| Karaoke@DAM | A | `GET http://cds1.clubdam.com/…/sample_1.mp4.m3u8` | 200 → `yes`, 403 → `no` | yes: 403 → `no` |
| J:COM On Demand | A | `GET auth.id2.zaq.ne.jp/login` (the sign-in page is only opened) | 200 → `yes`, 403 → `no` | yes: Cloudflare 403 "you have been blocked" → `no` (a geoblock or an anti-bot rule, impossible to tell) |
| WATCHA | A | `GET watcha.com/` (a redirect within the domain) | 200 → `yes`, 451 → `no`. The same check as in the KR catalogue | yes: 200 → `yes` |
| Rakuten TV JP | A | `GET api-live.tv.rakuten.co.jp/v1/contents/387878/playinfo?device_id=2` | `IS_FOREIGN` → `no`; `in_vod` → `yes`. RRC's second request (`webapi.nba.rakuten.co.jp`, NBA availability) was not carried over: it is a different product, and the host did not answer from the US | yes: `IS_FOREIGN` → `no` |
| KanColle | A | `GET http://203.104.209.7/kcscontents/twitter/maintenance_info.html` | 200 → `yes`, 403 → `no` | no: connection timeout |
| Uma Musume | A | `GET api-umamusume.cygames.jp/` | 404 → `yes` (the API's answer inside Japan), 403 → `no`. RRC sends an Android UA, cii an honest one | no: the host did not answer |
| Princess Connect! Re:Dive | A | `GET api-priconne-redive.cygames.jp/` | 404 → `yes`, 403 → `no`. RRC sends an Android UA, cii an honest one | no: HTTP/2 connection dropped |
| Konosuba Fantastic Days | B | `POST api.konosubafd.jp/api/masterlist` with the iOS app's UA | 200 → `yes`, 403 → `no`. The app's UA is needed because this is a game client API, not meant for a browser or `cii/…`. The game may be closed, in which case the check returns `error` | no: the host did not answer |
| Project Sekai | B | `GET game-version.sekai.colorfulpalette.org/1.8.1/<id>` with the iOS app's UA | 200 → `yes`, 403 → `no`. The reason for the UA is the same as for Konosuba | no |
| mora | A | `GET mora.jp/buy?…` (redirects within the domain) | 200 → `yes`; 403/500 → `no` (as in RRC) | yes: 302 → `/error` 500 → `no` |
| music.jp | A | `GET overseaauth.music-book.jp/globalIpcheck.js` | 403 or an empty response → `no`; `checkIp` → `yes` | yes: 403 → `no` |
| EroGameScape | A | `GET erogamescape.org/` | 200 with the string "18歳" → `yes`; 403 → `no`. In RRC any other response means "no", in cii `unknown` | no: connection reset |

## Excluded

| Service (RRC) | Reason |
|---|---|
| DMM (`bitcoin.dmm.com`) | the service is dead: the DMM Bitcoin exchange shut down in 2025 (customers were moved to SBI VC Trade); the host did not answer from the test environment |
| TVer | a chain of five requests: creating a "platform user", choosing a current episode, loading the Brightcove player's JS for `policyKey`; a static variant goes stale quickly, and one or two requests give no answer |
| WOWOW | a chain of four requests that looks for a free episode and `meta_id` on the pages; a hard-coded `meta_id` will go stale |
| VideoMarket | tier C: the Bearer JWT and cookies (`_ga`, `_td`, session IDs) are copied from someone else's browser session |
