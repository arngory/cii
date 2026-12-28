# Development

[Русская версия](DEVELOPMENT.ru.md)

## Building and checks

```bash
make check
```

```bash
make build
```

```bash
make cross
```

`make check` runs gofmt, `go vet` and the tests. `make cross` builds every target platform into `dist/` and writes `SHA256SUMS`. You need Go no older than the `go` line in `go.mod`; the exact toolchain is set by the `toolchain` line, and an older `go` downloads it by itself (`GOTOOLCHAIN=auto` is the default). To build without network access, run `go mod vendor` in advance. Besides `make check` and `make cross`, CI runs `govulncheck` over the modules and the standard library.

The tests do not access the internet: HTTP is tested with `httptest`, databases with synthetic records.

On macOS and Windows, CI also runs the tests and checks that fragmentation is really forbidden for the path MTU probes: the runner's interface is narrowed to MTU 1300 and packets of the limit size and one byte larger are sent through it.

Embedded reference data is updated by hand:

```bash
go generate ./internal/refdata
```

The `tools/gendata` generator is a developer tool: it is not part of the `cii` binary, so it talks to CLDR and OurAirports directly through `net/http`, without `internal/netx`.

## Releases

A `v*` tag starts `.github/workflows/release.yml`:

1. checks and cross-compilation;
2. download of DB-IP Lite by `cii data update` itself, directly from the publisher;
3. if the **`IPINFO_TOKEN`** secret is set in the repository, IPinfo Lite as well;
4. `go run ./tools/notices` produces `THIRD_PARTY_LICENSES.txt` (licences of the Go standard library, of all modules in the binary and of the embedded reference data) and `DATA-NOTICE.txt` (attribution, licence with a link, build date and sha256 for every attached database, from the manifest and the source registry), plus the SBOM `cii.cdx.json` in CycloneDX 1.5 format: the Go standard library, the modules in the binary and the embedded reference data. An SBOM attestation is issued for the binaries;
5. deb, rpm and apk packages (they include `THIRD_PARTY_LICENSES.txt`, the man page and the completion scripts, which the built binary prints itself: `cii man`, `cii completion`);
6. publication of the release with binaries, packages, `*.mmdb.gz`, `data-manifest.json`, both notice files and `SHA256SUMS`. If the release for the tag was already created by hand, the files are added to it, and an empty description is replaced with the `docs/RELEASE_NOTES_TEMPLATE.md` template.

7. update of `Formula/cii.rb` and `bucket/cii.json` in the `main` branch by a separate commit from `github-actions[bot]`; `brew tap arngory/cii https://github.com/arngory/cii` and `scoop bucket add cii https://github.com/arngory/cii` rely on them. The step is skipped for pre-releases (a tag with a hyphen). It does not fail the release: if the branch is protected from direct pushes, update the files by hand from `cii.rb` and `cii.json` attached to the release.

8. build and publication of the `ghcr.io/arngory/cii` image for amd64 and arm64 from `packaging/Dockerfile`: a `scratch` image with the binary and the runner's root certificates, tagged with the version and `latest` (only the version for pre-releases). This step does not fail the release either. A build provenance attestation is issued for the published image and stored in the registry next to it. On first publication GHCR creates the package as private: change its visibility once in the package settings on GitHub.

The AUR `PKGBUILD` is attached to the release but not published: AUR needs an account and an SSH key of the package owner.

The generator refuses to work if a module has no licence file, or a database has no attribution or licence link: a new dependency without a licence stops the release instead of slipping through without a notice.

Add the secret in Settings → Secrets and variables → Actions → New repository secret. Name: `IPINFO_TOKEN`, value: the token from https://ipinfo.io/dashboard. Inside the workflow the token is passed as `CII_IPINFO_TOKEN` and does not end up in the manifest.

## README and the picture

The README is a short entry page in both languages: what problem cii solves and for whom, the picture, how to run it, a table of sections and links. Details live in `docs/` (`USAGE.md`, `INSTALL.md` and the documents on checks); the README does not repeat them.

`make demo` builds the pictures in `docs/img/` from the same invented data as `cii --demo`, a run with `--extended` and the benchmark: a wide one of 124 columns (1074×1004) and a narrow one of 60 columns for screens under 700 pixels. The `TestDemoImagesAreCurrent` test fails if the screen has changed and the pictures were not rebuilt, and `TestDemoShowsEveryCheck` if a check was added, renamed or removed and the demo data was not updated.

The SVG is written so that browsers and Qt-based viewers, which only understand SVG Tiny, show it the same way: background sizes are numbers, not percentages (Qt reads `100%` as 100 units); the font is the single name `monospace`, without a list or CSS (Qt takes the whole attribute as one font name); frames and score bars are drawn with lines and rectangles, so they do not depend on the font, and every word sits on its own column. `TestWriteSVG` checks these rules.

`make social` builds the link preview picture (Settings → Social preview): `docs/img/social-preview.svg`, 1280×640, with a short version of the demo screen: every block is there in full, but only the checks listed in `socialChecks` are shown, so the text stays readable. GitHub only accepts a raster file, so `social-preview.png` lies next to it: a browser screenshot of that SVG at the same size. Take it again if the SVG changes.

## End-to-end test on recorded responses

`TestRecordedRun` in `cmd/cii` runs every region, service and reputation check that is on by default through the real network policy and ledger, but substitutes the file `cmd/cii/testdata/de-residential.replay` for the network (`netx.Options.Transport` is only set in tests). The test fails if a check contacts a host that is not in its rules, if a request went out without the address filled in or with a foreign User-Agent, or if a record in the file was never needed; it also compares the verdict, the profile and the screen.

File format: a line `=== METHOD URL CODE`, headers, an empty line, the body. Requests without a record get 503. `TestExtendedRunStaysWithinPolicy` runs all checks, including tier B and every regional catalogue, without records and makes sure that each request goes only to a declared host and has the address filled in.

The file contains only invented data (203.0.113.7, DE, AS64500): the responses follow the shape of real ones but are not copied from anyone's run.

## Documentation in two languages

English is the main language: `README.md`, `CREDITS.md` and `docs/`. Every document has a Russian version next to it with the `.ru.md` ending: `README.ru.md`, `docs/USAGE.ru.md`, `docs/catalogs/JP.ru.md`. Every paragraph changed in one language is changed in the other in the same commit. The structure (headings, tables, lists) is the same in both, so they can be compared line by line; `TestDocsAreTranslated` checks that every document has its pair and that links lead to existing files. The exception is `docs/RELEASE_NOTES_TEMPLATE.md`, which exists only in English.

## Review loop (Claude Code Stop hook)

`.claude/settings.json` registers the Stop hook `.claude/hooks/review-on-stop.sh`. When Claude Code tries to finish its answer, the hook:

1. collects the code diff (`*.go`, `go.mod`, `go.sum`, `Makefile`, `*.sh`, workflows) against `origin/main`, including untracked files;
2. lets it stop if the diff is empty or was already found clean (compared by sha256);
3. otherwise starts a separate reviewer through `claude -p` with the instructions from `.claude/hooks/review-prompt.md`; the reviewer may read the repository and run `go build/vet/test` and `gofmt`;
4. on `VERDICT: ISSUES`, blocks the stop and returns the findings; Claude fixes them, and the review repeats on the next attempt to stop;
5. on `VERDICT: CLEAN`, remembers the diff hash and lets it stop.

The review covers code only: comments and documentation are not assessed. Protection from an endless loop: no more than `CII_REVIEW_MAX_ROUNDS` rounds in a row (12 by default). If the `claude` CLI is unavailable or the reviewer returned no verdict, stopping is allowed with a warning. The nested reviewer runs with hooks disabled and `CII_REVIEW_HOOK=1`, so that it does not trigger the hook recursively. State is kept in `.claude/review-state/` (in `.gitignore`).

To run the same review by hand:

```bash
echo '{}' | CLAUDE_PROJECT_DIR=$PWD .claude/hooks/review-on-stop.sh
```

## Style

- Code without explanatory comments: explanations go to `docs/`.
- All network access only through `internal/netx`; every new host is a policy rule with a stated purpose.
- Service checks state their tier (A/B) and the source of the idea.

## Fuzzing

`make fuzz` (30 seconds per target by default, `FUZZTIME=5m make fuzz` for longer) feeds arbitrary bodies, statuses and headers to the response parsing of all region, service, catalogue and risk checks, as well as to the parsers of offline lists, fio output and censorship DNS responses. The seed examples also run in a plain `go test`. Go saves the crashes it finds in the package's `testdata/fuzz/`; commit such a file together with the fix.
