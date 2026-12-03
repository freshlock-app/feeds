# Vulnerability feed collector

Builds the data behind Freshlock's Vulnerabilities column: public CVE data (NVD, the vendors' CVE List,
CISA KEV) split into 256 signed shards, so Freshlock downloads only the shards its apps' vendors
hash into and nothing about the Mac leaves it. Design: `wiki/raw/specs/2026-12-03-cve-badges-design.md`.

Published daily by GitHub Actions (`.github/workflows/build.yml`) at <https://freshlock-app.github.io/feeds/>,
signed with Freshlock's release key (repository secret `FEEDS_SIGNING_KEY`; optional `NVD_API_KEY`).
The source of truth is the `feeds/` folder of the Freshlock repository; this repository mirrors it.

Python 3 standard library only, plus the `openssl` command (Ed25519, OpenSSL 3 or later).

```bash
python3 -m unittest discover -s tests -t .     # unit tests (in Freshlock: ./scripts/test-feeds.sh)
python3 -m collector build --out out           # full build (see below)
```

Data: [NVD](https://nvd.nist.gov) (this product uses data from the NVD API but is not endorsed or certified
by the NVD), the [CVE List](https://github.com/CVEProject/cvelistV5), CISA's
[Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog.
No EPSS scores: they change daily for almost every CVE, which would make every shard new every day.

`vectors/normalize.json` is shared with the Swift client's tests: change both sides together.

The first build downloads all of NVD (about 420,000 records; ~25 minutes without a key, set `NVD_API_KEY`
for ~3); later builds fetch only what changed. Downloads are cached in `.cache/`, the output goes to `out/`
(both git-ignored). `--offline` rebuilds from the cache. The signing key is created on first use at
`~/.freshlock/feeds-dev-ed25519.pem` (development key; Debug builds of Freshlock trust its public half).

## Wire format (schema 1)

- `manifest.json`: `{"schema": 1, "generatedAt": "2026-12-03T12:00:00Z", "shards": {"<2 hex>": "<sha256 of the shard file>"}}`
- `manifest.sig`: 64 bytes, Ed25519 over the exact bytes of `manifest.json`.
- `shards/<2 hex>.json`: vendors whose normalized name (or an alias) hashes there —
  `sha256(normalize.vendor(name))`, first two hex digits:

```json
{"vendors": {"notion": {"aliases": [], "products": {"notion": {
  "domains": ["notion.so"], "mentionedWithMac": true, "macPlausible": true,
  "cves": [{"id": "CVE-2024-23743", "ranges": [{"endIncluding": "3.1.0"}], "severity": "LOW", "score": 3.3,
            "exploited": false, "disputed": false, "published": "2024-01-28"}]}}}}}
```

A range holds `exact`, or any of `startIncluding` / `startExcluding` / `endIncluding` / `endExcluding`.
`severity` is `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` or null; `score` may be null.
`domains` are reference sites (`host/owner/repo` on code hosts; aggregators left out). `aliases` are the
normalized names of other vendors filed with the same product and site (`postman` / `getpostman`).
A vendor is filed whole in the shards of its own key and of each alias; each product is also filed alone
under its main site's label (the site most of its CVEs cite: `konghq:insomnia` under `insomnia`), so an
app's homepage finds it. The client merges a vendor's parts.
