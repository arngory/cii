# NA catalogue — North America

[Русская версия](../ru/catalogs/NA.md)

A port of the `NA_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_na.go`, tests in `region_na_test.go`, tier B identifiers in `internal/clientids/region_nasa.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md). The catalogue is chosen for US and CA.

One check is one request. The User-Agent is honest (`cii/…`); RRC's browser headers `sec-ch-*` and `sec-fetch-*` were not carried over. Where RRC looks at the final address after redirects (`url_effective`), cii requests the page without following them (`NoRedirect`) and reads `Location`: the engine does not expose the final URL, and the network policy would block a move to a foreign domain anyway. An unfamiliar redirect gives `unknown` with the address in `reason`, not "yes".

"Verified live" means one GET on 9 November 2026 from a data centre in the US (AS396982, San Francisco) with the UA `cii/…`; only tier A requests were verified this way. The responses were run through the `Eval` functions, and the result is given in the table. There were no live requests for tier B: the logic is taken from RRC and pinned by tests on synthetic responses.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| Paramount+ | A | `GET www.paramountplus.com/` (following redirects) | `pageProps.region` in `__NEXT_DATA__`: a country code → `yes` with the country; `intl` → `no`; otherwise `unknown` | yes: `yes (US)` |
| Acorn TV | A | `GET acorn.tv/` | "not yet available in your"/"unavailable in your" → `no`; a `signup.acorn.tv` link with 200 → `yes` | yes: `yes` |
| BritBox | A | `GET www.britbox.com/` without following the redirect | `Location` with `locationnotsupported`/`locationnotvalidated`/`britbox.co.uk` → `no`; 200 with the word BritBox → `yes`; another redirect → `unknown`. The body of the American page also links to `britbox.co.uk`, so the sign is looked for only in `Location` | yes: `yes` |
| Shudder | A | `GET www.shudder.com/` | "not available"/"not yet available"/"403 ERROR" → `no`; 200 with the word Shudder → `yes` | yes: `yes` |
| Fubo TV | A | `GET api.fubo.tv/v3/location` | `NO_SERVICE_IN_COUNTRY` → `no`; `network_allowed` true → `yes`, false → `no`; the country is `country_code2`. RRC sends the site's `Origin`/`Referer`, the endpoint answers without them too | yes: `yes (US)` |
| Tubi TV | A | `GET tubitv.com/` | "not currently available in your area" → `no`; `manifest` with 200 → `yes`. RRC requests `/home`, which is now a 301 to `/` | yes: `yes` |
| Pluto TV | A | `GET pluto.tv/` without following the redirect | `Location` with `plutotv-is-not-available` → `no`; 200 with the words "Pluto TV" → `yes`, the country comes from `"region"`; another redirect → `unknown` | yes: `yes (US)` |
| KOCOWA | A | `GET www.kocowa.com/` | 403 → `no`; 200 with the word KOCOWA → `yes` | yes: `yes` |
| AMC+ | A | `GET www.amcplus.com/` without following the redirect | `Location` with `geographic-restriction` or 403 → `no`; 200 with the word "AMC+" → `yes` | yes: `yes` |
| NFL+ | A | `GET www.nfl.com/plus` without following the redirect | `Location` with `nfl-game-pass`/`gpi.nfl.com` → `no`; 200 with the word "NFL+" → `yes`. The address has no trailing `/`: `/plus/` answers 308 to `/plus` | yes: `yes` |
| Philo | A | `GET content-us-east-2-fastly-b.www.philo.com/geo` | `status` SUCCESS → `yes`, FAIL → `no`; the country is `country` | yes: `yes (US)` |
| FXNOW | A | `GET fxnow.fxnetworks.com/` | "is not accessible" → `no`; "FX Movies" with 200 → `yes` | yes: `yes` |
| CW TV | A | `GET www.cwtv.com/` | 403/451 → `no`; 200 with the words "The CW" → `yes` | yes: `yes` |
| A&E TV | A | `GET play.aetv.com/` | the country comes from the `aetn-country-code` header (or the `AETN-Country-Code` cookie, as in RRC): US/CA → `yes`, another → `no`, none → `unknown`. RRC's first request to `link.theplatform.com` with a media identifier from the player was not carried over: the site's country is visible without it | yes: `yes (US)` |
| Sling TV | A | `GET www.sling.com/` without following the redirect | `Location` with `geo-block` → `no`; 200 with the word Sling → `yes` | yes: `yes` |
| Peacock TV | A | `GET www.peacocktv.com/` without following the redirect | `Location` with `unavailable` → `no`; 200 with the word Peacock → `yes`, the country comes from `"territory"`. The word `unavailable` is also in the body of the ordinary page, so it is looked for only in `Location` | yes: `yes (US)` |
| DirecTV Stream | A | `GET stream.directv.com/watchnow` | 403 → `no`; 200 with the word DIRECTV → `yes` | yes: `yes` |
| Hotstar | A | `GET www.hotstar.com/` without following the redirect | 403/475 → `no`; the country comes from the `geo=` cookie; US → `no` (the service is closed in the US); matches the region in `Location` (`/ca`) → `yes`; otherwise `unknown` | yes: `geo=US`, `Location: /us` → `no (US)` |
| CBC Gem | A | `GET www.cbc.ca/g/stats/js/cbc-stats-top.js` | `"country"` CA → `yes`, another → `no`, none → `unknown` | no: `www.cbc.ca` did not answer from the development environment (HTTP/2 stream reset, then a timeout) |
| HBO Max | A | shared check (`shared.go`), `GET www.hbomax.com/` with an honest UA | the country comes from the `countryCode=` cookie: US or present in the `"url":"/xx/yy"` list → `yes`; not in the list → `no`; 403 → `ipblock`; otherwise `unknown`. RRC uses `www.max.com`; the service has returned to the name HBO Max | partly: Akamai 403 from a data centre → `ipblock` |
| NBA TV | A | shared check (`shared.go`), `GET www.nba.com/watch/` with an honest UA | "Service is not available in your region" → `no`; 403 → `ipblock`; 200 → `yes`. In RRC the absence of the phrase = "yes"; cii needs a 200 response | partly: Akamai 403 from a data centre → `ipblock` |
| NBC TV | B | `POST geolocation.digitalsvc.apps.nbcuni.com/geolocation/live/usa` with `Authorization: NBC-Basic key="usa_live"…`, `client: oneapp`, `Origin`/`Referer` `www.nbc.com` and the web client's JSON body | `restricted` false → `yes`, true → `no`. `app-session-id` is a random UUID on every run, as in RRC | no |
| encoreTVB | B | `GET edge.api.brightcove.com/playback/v1/accounts/5324042807001/videos/6005570109001` with a Brightcove policy key (`Accept: application/json;pk=…`) and `Origin: www.encoretvb.com` | `error_subcode` `CLIENT_GEO` → `no`; 200 with `sources` → `yes`; another `error_subcode` → `unknown`. In RRC no error = "yes"; cii needs a list of sources | no |
| Crave | B | `GET capi.9c9media.com/destinations/crave_atexace/…/manifest.mpd?…` with `Origin`/`Referer` `www.crave.ca` | "Geo Constraint Restrictions" → `no`; `video.9c9media.com` with 200 → `yes` | no |

Why tier B: NBC TV, encoreTVB and Crave use keys, bodies or content identifiers taken from the service's web client, and the `Origin`/`Referer` headers of its site. HBO Max and NBA TV stay in tier A with an honest User-Agent: from a data centre Akamai answers them with `403 Access Denied`, and cii shows this as `ipblock` instead of spoofing the UA. Blocking by UA can only be told from blocking of the data centre address by a request with a browser UA, which was not sent in the development environment; an ordinary response is expected from a home address.

NBA TV and Fubo TV are also in RRC's Sport block; so is ESPN+, but it is excluded (see below).

## Not included

| Service (RRC function) | Reason |
|---|---|
| Hulu (`HuluUS`) | tier C: signing in to someone else's account; RRC hard-codes an e-mail and password, session cookies and a reCAPTCHA Enterprise token |
| ESPN+ (`ESPNPlus`) | tier C: the `subject_token` of someone else's device session from the `cookies` file, which RRC downloads from GitHub on every run; then a chain of two requests |
| FOX (`Fox`) | a request for a video fragment (`.ts`) at a hard-coded address with the identifier of someone else's playback session (`pbs=`): this downloads content on someone else's session rather than checking a page |
| Discovery+ (`DiscoveryPlus`) | a chain of three requests (`bootstrapInfo` → anonymous token → catalogue with the token cookie). The `probe` engine only runs requests defined in advance and does not pass values from one response to another |
| TLC GO (`TLCGO`) | a chain: the anonymous token from the first response is passed to the second |
| MGM+ (`EPIX`) | a chain: the `session_token` from `POST /v2/sessions` (with the web client's `apikey`) is passed to the GraphQL `PlayFlow` |
| Starz (`Starz`) | a chain: a value from the first response is passed to the second as `AuthTokenAuthorization` |
| SonyLIV (`SonyLiv`) | a chain of three requests with a JWT from the page. The page alone is unreliable: it is rendered on the server and contains the geodata of the rendering server (live: IP 35.187.x, Chicago, not the client's address), so a simplified check would give a false "yes" |
| MathsSpot Roblox (`GameTest_MathsSpot`) | the API path and frontend version are taken from the page, then `startSession` of now.gg cloud gaming with random identifiers: a chain that creates a game session |
| Meta AI (`WebTest_MetaAI`) | `www.meta.ai` answers 403 with a JS challenge page (`__rd_verify_…?challenge=3`); passing such a challenge means bypassing anti-bot protection (tier C) |
| Crunchyroll (`Crunchyroll`) | RRC checks not Crunchyroll but the third-party geo service `c.evidon.com/geo/country.js` (country = US → "yes"); the response says nothing about Crunchyroll's availability |
| Crackle (`Crackle`) | the service is closed: `prod-api.crackle.com` does not resolve in DNS, `www.crackle.com` has a CNAME to CloudFront without an address (verified on 9 November 2026) |
| Popcornflix (`Popcornflix`) | RRC's endpoint `popcornflix-prod.cloud.seachange.com` is NXDOMAIN; the site `popcornflix.com` is alive, but no sign of geoblocking was found on it |
| KBS America (`KBSAmerican`) | commented out in RRC itself |

## Limitations and open questions

- Hotstar was only verified from the US (where the service is closed); the `yes` path for Canada is taken from RRC (`Location` with `/ca` and `geo=CA`).
- Pluto TV, BritBox, AMC+, NFL+, Sling and Peacock were only verified for "yes" from the US; the format of the "no" redirect is taken from RRC. If the first redirect outside the US turns out to be an intermediate address, the check returns `unknown` with the redirect address, not a false answer.
- HBO Max, Paramount+, Hotstar, NBA TV, Fubo TV, Acorn TV, BritBox, Shudder and AMC+ are in other catalogues too; they share one implementation (`internal/services/shared.go`), and with `--catalog all` each request is sent once.
- Tier B checks were not run live; if keys or APIs change, they give `unknown`/`error`, not a false "yes".
