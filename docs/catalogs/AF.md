# AF catalogue — Africa

[Русская версия](../ru/catalogs/AF.md)

A port of the `AF_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_af.go`, tests in `region_af_test.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md); porting principles are in [NA.md](NA.md).

"Verified live" means one GET on 9 November 2026 from a data centre in the US with the UA `cii/…`. Responses from Africa were not observed.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| DStv | A | `GET authentication.dstv.com/favicon.ico` | 404 → `yes`; 403/451 → `no` (CloudFront geo restriction); other responses → `unknown`/`error`. This is RRC's sign: it shows whether CloudFront lets you reach DStv's authorisation site, not whether the catalogue is available | yes: 404 (`x-cache: Error from cloudfront`) → `yes`, so the geo restriction of the authorisation site does not trigger from the US |
| Viu | A | `GET www.viu.com/` without following the redirect | `Location` `/ott/no-service/` → `no`; `/ott/<cc>/…` → `yes` with the country; another redirect → `unknown` | yes: `Location: /ott/no-service/` → `no` |

## Not included

| Service (RRC function) | Reason |
|---|---|
| Showmax (`Showmax`) | the service does not respond: `showmax.com` and `www.showmax.com` do not resolve in DNS (Akamai name servers answer REFUSED, "lame delegation", 9 November 2026). Besides, RRC used a browser UA and counted any response without the `activeTerritory` cookie as "no", including a failure |
| Paramount+ | commented out in RRC's own AF block |
