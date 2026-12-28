# SA catalogue — Latin America

[Русская версия](../ru/catalogs/SA.md)

A port of the `SA_UnlockTest` block from [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (RRC). Code is in `internal/services/region_sa.go` (the checks are shared with the NA catalogue and implemented in `region_na.go`), tests in `region_sa_test.go`. General rules are in [NETWORK_POLICY.md](../NETWORK_POLICY.md) and [MODULES.md](../MODULES.md); porting principles are in [NA.md](NA.md).

"Verified live" means one GET on 9 November 2026 from a data centre in the US with the UA `cii/…`, tier A only. Responses from Latin America were not observed.

## Included

| Service | Tier | Request | Logic | Verified live |
|---|---|---|---|---|
| Paramount+ | A | `GET www.paramountplus.com/` (following redirects) | `pageProps.region`: a country code → `yes` with the country; `intl` → `no`; otherwise `unknown` | yes, from the US: `yes (US)`; a Latin American response was not observed |
| HBO Max | B | `GET www.hbomax.com/` with a browser User-Agent | 200 and a country in `countryCode=`: US or present in the `"url":"/xx/yy"` list → `yes`; not in the list → `no`; no country or no list → `unknown` | partly: honest UA → Akamai 403 → `error`; the reason for tier B is in [NA.md](NA.md) |

## Not included

| Service (RRC function) | Reason |
|---|---|
| DirecTV Go (`DirecTVGO`) | RRC's sign no longer works: `www.directvgo.com/registrarse` answers 301 to `/co/registrarse`, which is a 404; from the US the home page redirects to `/ar/home` (200). The region in the address, by which RRC says "yes", is unrelated to availability: from the US it would give a false "yes (AR)". The service was renamed DGO, and no reliable sign was found |
| Star+ | in RRC's array of labels, but there is no function; in 2024 the service was merged into Disney+ (checked in the multi-region set) |
