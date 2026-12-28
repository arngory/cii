# OC catalogue — Oceania (Australia, New Zealand)

[Русская версия](../ru/catalogs/OC.md)

A port of the `OA_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_oc.go`, tests in `region_oc_test.go`, tier B identifiers in `internal/clientids/region_eoss.go`. The NBA TV, Acorn TV, BritBox and Paramount+ checks are shared with the EU and SPORT catalogues and described in [EU.md](EU.md) and [SPORT.md](SPORT.md).

One check is one request with an honest User-Agent. Where RRC looks at the final address after redirects, cii does not follow the redirect and reads `Location`.

"Verified live" means one GET on 9 November 2026 from a data centre in the US (AS396982) with the UA `cii/…`, tier A only.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| NBA TV | A | `GET www.nba.com/watch/` | 403 → `ipblock`; 200 with "Service is not available in your region" → `no`; another 200 → `yes`. In RRC, Akamai's "Access Denied" gave a false "yes"; in cii it is `ipblock` | partly: Akamai 403 → `ipblock` |
| Acorn TV | A | see [EU.md](EU.md) | | yes |
| BritBox | A | see [EU.md](EU.md) | | yes |
| Paramount+ | A | see [EU.md](EU.md) | | yes |
| AMC+ | A | `GET www.amcplus.com/` without following the redirect | `Location` with `geographic-restriction` or 403 → `no`; 200 → `yes`; another redirect → `unknown` | yes: 200 → `yes` |
| DocPlay | A | `GET www.docplay.com/subscribe` without following the redirect | `Location` with `geoblocked` or 403 → `no`; 200 with the page "hasn't launched in your part of the world" (background `background-geoblocked`) → `no`; another 200 with the word DocPlay → `yes`. The sign of the stub page was added: from the US it is served with code 200, and RRC's logic "200 = yes" was wrong | yes: stub → `no` |
| ABC iview | A | `GET api.iview.abc.net.au/v2/show/abc-kids-live-stream/video/LS1604H001S00?…` | "unavailable outside Australia" → `no`; `"playable":true` with 200 → `yes` | yes: `no` |
| 9Now | A | `GET login.nine.com.au/` | "Geoblock" (page title "Geoblocked") → `no`; "Log in to" with 200 → `yes` | yes: 403 "Geoblocked" → `no` |
| 10 Play | A | `GET e410fasadvz.global.ssl.fastly.net/geo` (10 Play's geo endpoint) | `allow` true → `yes`, false → `no` | yes: `{"state":"WA","allow":false}` → `no` |
| SBS On Demand | A | `GET www.sbs.com.au/api/v3/network?context=odwebsite` | `get.response.country_code` AU → `yes (AU)`, another country → `no` with the country | yes: `no (US)` |
| Sky Go NZ | B | `GET login.sky.co.nz/authorize?…` — an Auth0 address with the Sky Go web client's `client_id`, `state`, `nonce` and PKCE challenge | 200 → `yes`, 403 → `no`. No sign-in is performed | no |

## Not included

| Service (RRC function) | Reason |
|---|---|
| SonyLIV (`SonyLiv`) | a chain with a JWT from the page, see [EU.md](EU.md) |
| Binge (`Binge`) | from the US `auth.streamotion.com.au` answers 302 to `streamotion.com.au`; RRC follows the redirect and counts 200 as "yes": a false "yes" outside Australia, and there is no other sign |
| 7plus (`7plus`) | the address hard-codes a signed `akamai_token` with `exp=1672500385` (December 2022): the token has expired, and RRC counts any response except 200 as "no", so the check always says "no"; a signed link from someone else's session is tier C |
| Optus Sport (`OptusSports`) | an endpoint that checks whether an account exists (`userauth/validate/…/username/<e-mail>`) with someone else's e-mail address: we do not send requests to account functions with other people's data |
| Kayo Sports (`KayoSports`) | `billingapi.streamotion.com.au/v2/offers/kayo/` answers 200 with a list of plans from the US (verified with a plain GET without `Origin`); the logic "200 = yes" would give a false "yes" |
| Neon TV (`NeonTV`) | tier C: the header and body are taken from RRC's remote `cookies` file: a bearer token of someone else's session and the GraphQL mutation `UpdateAccount` with an e-mail and password |
| ThreeNow (`ThreeNow`) | the host `bravo-livestream.fullscreen.nz` no longer resolves in DNS: the service or stream is closed |
| Māori+ (`MaoriTV`) | a chain of four requests: page → JS bundle → Brightcove player → policy key → playback API |

## Limitations

- On a redirect to an unknown address the AMC+, DocPlay and BritBox checks give `unknown`, not a guess about the country.
- Sky Go NZ (tier B) was not run live.
