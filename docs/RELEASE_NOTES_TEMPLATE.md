The `cii-<os>-<arch>` binaries are built statically (CGO disabled); checksums are in `SHA256SUMS`. Licences of the third-party code and data in the binary are collected in `THIRD_PARTY_LICENSES.txt`.

The `*.mmdb.gz` files are snapshots of the offline databases at build time, unmodified, only compressed with gzip. `cii` does not download them itself: unpack the ones you need into the data directory (`cii data status` shows the path), or run `cii data update` to get fresh databases directly from their publishers. The source, licence and build date of each database are in `DATA-NOTICE.txt`.

Attribution:
- IP Geolocation by DB-IP (https://db-ip.com), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
- IP address data powered by IPinfo (https://ipinfo.io), [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) (if the release contains `ipinfo-lite.mmdb.gz`)
