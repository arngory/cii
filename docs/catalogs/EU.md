# EU catalogue — Europe

[Русская версия](../ru/catalogs/EU.md)

A port of the `EU_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_eu.go`, tests in `region_eu_test.go`, tier B identifiers in `internal/clientids/region_eoss.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md).

One check is one request with an honest User-Agent (RRC's browser UA, `sec-ch-*` and other browser headers were not carried over). Where RRC looks at the final address after redirects, cii requests the page without following the redirect (`NoRedirect`) and reads the `Location` header: the engine does not expose the final URL, and the network policy would block a move to another domain anyway.

"Verified live" means one GET on 9 November 2026 from a data centre in the US (AS396982) with the UA `cii/…`; only tier A requests were verified this way. There were no live requests for tier B: the logic is taken from RRC and pinned by tests on synthetic responses.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| Paramount+ | A | `GET www.paramountplus.com/` (following redirects) | `pageProps.region` in `__NEXT_DATA__`: a country code → `yes` with the country; `INTL` → `no`; otherwise `unknown` | yes: `yes (US)` |
| HBO Max | A | `GET www.hbomax.com/` (following redirects) | the country comes from the `countryCode` cookie; 403 → `ipblock`; country US or present in the `"url":"/xx/yy"` list on the page → `yes`; not in the list → `no`; no country or no list → `unknown`. RRC uses `www.max.com`; the service has returned to the name HBO Max | partly: Akamai 403 with `countryCode=US` → `ipblock (US)`; the path with a page body was not observed |
| SkyShowTime | A | `GET www.skyshowtime.com/` | 403 or a `where-can-i-stream` link → `no`; `"territory":"XX"` → `no`; `"territory":"PL"` or the `activeTerritory` cookie → `yes` with the country. The `"territory"` sign was added from a live response | yes: `"territory":"XX"` → `no` |
| BritBox | A | `GET www.britbox.com/` without following the redirect | `Location` with `locationnotsupported`/`locationnotvalidated`/`britbox.co.uk` → `no`; 200 → `yes`; another redirect → `unknown` | yes: 200 (BritBox US) → `yes` |
| Megogo | A | `GET megogo.net/en` | the word `VPN` on the page → `ipblock`; a country in `data-geo` → `yes`; otherwise `unknown`. In RRC "no VPN" = "yes"; cii also needs `data-geo` | yes: `yes (US)` |
| Setanta Sports | B | `GET dce-frontoffice.imggaming.com/api/v2/consent-prompt` with the web client's `Realm` and `x-api-key` headers | `outsideAllowedTerritories` false → `yes`, true → `no` | no |
| Hotstar | A | `GET www.hotstar.com/` without following the redirect | 403/475 → `no`; the country comes from the `geo=` cookie; US → `no` (the service is closed in the US); matches the region in `Location` (`/sg`) → `yes`; otherwise `unknown` | yes: `geo=US`, `Location: /us` → `no (US)` |
| Channel 4 | A | `GET www.channel4.com/simulcast/channels/C4` | 200 → `yes`, 403 → `no` | yes: 403 JSON → `no` |
| BBC iPlayer | A | `GET open.live.bbc.co.uk/mediaselector/6/…/bbc_one_london/…` | `geolocation` → `no`; `vs-hls-push-uk` → `yes` | yes: `"result":"geolocation"` → `no` |
| Acorn TV | A | `GET acorn.tv/` | "not yet available in your"/"unavailable in your" → `no`; a `signup.acorn.tv` link with 200 → `yes` | yes: `yes` |
| Shudder | A | `GET www.shudder.com/` | "not available"/"not yet available"/"403 ERROR" → `no`; `movies` with 200 → `yes` | yes: `yes` |
| Canal+ | A | `GET boutique-tunnel.canalplus.com/` without following the redirect | `Location` with `other-country-blocking` → `no`; 200 → `yes`; otherwise `error`/`unknown` | partly: 403 "Unexpected Request" → `error` (a geoblock or an anti-bot rule, impossible to tell) |
| Molotov | A | `GET fapi.molotov.tv/v1/open-europe/is-france` | `is_france` true → `yes`, false → `no` | yes: `no` |
| ZDF | A | `GET ssl.zdf.de/geo/de/geo.txt/` | 404 → `yes` (the answer inside Germany), 403 → `no`. RRC sends an Android UA, cii an honest one | yes: Akamai 403 → `no` |
| Rai Play | A | `GET mediapolisvod.rai.it/relinker/relinkerServlet.htm?cont=…` | `video_no_available` or `<geoprotection>N` → `no`; `Y` → `yes`; no tag → `unknown` | yes: `no` |
| Sky CH | A | `GET www.sky.ch/` without following the redirect | 403 or `Location` with `out-of-country` → `no`; 200 → `yes`. RRC requests `sky.ch`, which redirects to `www.sky.ch` | yes: CloudFront 403 `FW_ERROR` → `no` |
| Rakuten TV | B | `POST gizmo.rakuten.tv/v3/me/start` with a JSON description of a web device, `Origin`/`Referer` `www.rakuten.tv` | "is not available" → `no`; `VPN`/`forbidden` → `ipblock`; `iso3166_code` + `streaming_drm_types` → `yes` with the country | no |
| Sky Go | B | `GET skyid.sky.com/authorise/skygo?…` with `client_id=sky` and `redirect_uri=skygo://auth` from the app | a sign-in form (`Sign in</h3>`, `skygoSignin`) → `yes`; an Akamai "Access Denied" page → `no`. No sign-in is performed, the page is only opened | no |
| ITVX | B | `POST magni.itv.com/playlist/itvonline/ITV/10_4782_0001.001` with a JSON description of the client, `Origin`/`Referer` `www.itv.com` | "Outside Of Allowed Geographic" → `no`; `Playlist` with 200 → `yes` | no |
| Channel 5 | B | `GET cassie.channel5.com/api/v2/live_media/my5desktopng/C5.json?timestamp=…&auth=…` | `code` 3000 → `no`, 4003 → `yes` (as in RRC: access is there, authorisation is needed). `auth` is a web client constant, `timestamp` is the time cii was started | no |
| Sky DE | B | `GET edge.api.brightcove.com/playback/v1/accounts/…/videos/…` with a Brightcove policy key (`Accept: application/json;pk=…`) and `Origin: www.sky.de` | `error_subcode` `CLIENT_GEO` → `no`; 200 with `sources` → `yes`; another `error_subcode` → `unknown`. In RRC no error = "yes"; cii needs a list of sources | no |
| Videoland | B | `POST api.videoland.com/subscribe/videoland-account/graphql`, the `IsOnboardingGeoBlocked` query, the web client's `apollographql-client-name` header and `Origin` | `isOnboardingGeoBlocked` false → `yes`, true → `no` | no |

Why tier B: Setanta, Rakuten TV, ITVX, Videoland, Sky DE and Channel 5 use keys, request bodies or `Origin`/`Referer` headers taken from the service's web client; Sky Go uses an OAuth address with the app's `client_id`. The User-Agent is honest in all tier B checks.

## Not included

| Service (RRC function) | Reason |
|---|---|
| Discovery+ (`DiscoveryPlus`) | a chain of three requests: `bootstrapInfo` → anonymous token → catalogue with the token cookie. The `probe` engine only runs requests defined in advance and does not pass values from one response to another; besides, the limit is one or two requests |
| SonyLIV (`SonyLiv`) | the JWT `securityToken` from the page is passed to the API, then the country from the second response goes into a third request. A chain with a dynamic token; the page alone can only say "no" |
| MathsSpot Roblox (`GameTest_MathsSpot`) | the API path and frontend version are taken from the page, then `startSession` of now.gg cloud gaming with random session identifiers: a chain that creates a game session |
| Joyn (`Joyn`) | anonymous sign-in (`auth/anonymous`) → bearer token → entitlement request with `x-api-key`: a chain with a token from the first response |
| NLZIET (`NLZIET`) | tier C: RRC hard-codes the bearer token of someone else's account (it contains the user's e-mail and userId), and the token expired in 2024 anyway |
| NPO Start Plus (`NPO_Start_Plus`) | the player token from the first response is passed to the second request: a chain |
| Movistar+ (`MoviStarPlus`) | unreliable sign: `contratar.movistarplus.es` answers 200 from the US although the service only works in Spain; RRC's logic "200 = yes" would give a false "yes" |
| Amediateka (`Amediateka`) | unreliable sign: `www.amediateka.ru` answers 200 with the ordinary home page from the US, with neither a redirect to `unavailable` nor a 503; this response does not tell available from unavailable |

## Limitations and open questions

- Diagnostics without the honest UA (comparing the Canal+, HBO Max and ZDF responses with a browser User-Agent) was forbidden by the session policy in the development environment and was not done. A 403 therefore stays `error` for Canal+ and `ipblock` for HBO Max: it is unclear whether the refusal is due to the data centre address or the User-Agent.
- SkyShowTime, Hotstar and Paramount+ were only verified on a response from a country where the service is unavailable or at home; the response format for a European country with the service is taken from RRC and was not observed.
- Tier B checks were not run live; if keys or APIs change, they give `unknown`/`error`, not a false "yes".
