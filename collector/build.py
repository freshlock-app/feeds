"""Turns NVD / cvelistV5 / KEV / EPSS data into vulnerability shards (wire format: `feeds/README.md`)."""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from . import normalize, platforms, sign

BOUNDS = {"versionStartIncluding": "startIncluding", "versionStartExcluding": "startExcluding",
          "versionEndIncluding": "endIncluding", "versionEndExcluding": "endExcluding"}
CODE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "sourceforge.net"}
# Reference sites shared by unrelated products: never evidence of who makes an app.
AGGREGATORS = {"nist.gov", "mitre.org", "cve.org", "securityfocus.com", "exploit-db.com", "packetstormsecurity.com",
               "securitytracker.com", "vuldb.com", "huntr.dev", "huntr.com", "wpscan.com", "openwall.com",
               "seclists.org", "jvn.jp", "cert.org", "zerodayinitiative.com", "medium.com", "youtube.com",
               "twitter.com", "x.com", "talosintelligence.com", "snyk.io", "hackerone.com", "gentoo.org",
               "debian.org", "ubuntu.com", "redhat.com", "suse.com", "fedoraproject.org", "apple.com",
               "netapp.com", "github.io", "blogspot.com", "wordpress.org", "osv.dev", "cisa.gov",
               "first.org", "trendmicro.com", "tenable.com", "rapid7.com", "vulncheck.com", "patchstack.com",
               "wordfence.com", "gist.github.com", "drive.google.com", "docs.google.com",
               # Hosting platforms: each subdomain is someone else's.
               "sites.google.com", "wordpress.com", "readthedocs.io", "gitbook.io", "netlify.app", "vercel.app",
               "herokuapp.com", "amazonaws.com", "googleapis.com", "sourceforge.io", "cloudfront.net",
               "azurewebsites.net", "notion.site", "pages.dev", "gitlab.io"}
# "co.uk" and the like: the label before them is the company's, so `site` keeps three labels there.
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}
METRICS = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]
UNSET_VERSIONS = {"", "*", "-", "0", "n/a", "unspecified", "unknown"}


def site(url: str) -> str:
    """A reference's site: the registrable domain, or `host/owner/repo` on code hosts."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    parts = host.split(".")
    country = len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2
    domain = ".".join(parts[-3:] if country else parts[-2:]) if len(parts) >= 2 else host
    if domain in CODE_HOSTS:
        segments = [s.lower() for s in parsed.path.split("/") if s][:2]
        return domain + "/" + "/".join(segments) if len(segments) == 2 else ""
    if domain in AGGREGATORS or host in AGGREGATORS:
        return ""
    return domain


def severity(cve: dict):
    """(severity, score) from the newest CVSS version present, the primary scorer's first."""
    metrics = cve.get("metrics") or {}
    for key in METRICS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        level = data.get("baseSeverity") or entry.get("baseSeverity")
        return (level.upper() if level else None), data.get("baseScore")
    return None, None


def domain_keys(domains) -> set:
    """Vendor keys a product's sites stand for: the label before the top-level domain ("insomnia.rest" →
    `insomnia`), as the client derives a key from an app's homepage. Code-host repos give none."""
    keys = set()
    for domain in domains:
        labels = domain.split(".")
        if "/" in domain or len(labels) < 2:
            continue
        label = labels[-3] if len(labels) >= 3 and labels[-2] in SECOND_LEVEL else labels[-2]
        if label in SECOND_LEVEL:
            continue
        key = normalize.vendor(label)
        if key:
            keys.add(key)
    return keys


def disputed(cve: dict) -> bool:
    tags = {t for tag in cve.get("cveTags") or [] for t in tag.get("tags", [])}
    return "disputed" in tags or "** DISPUTED **" in platforms.english(cve)


def not_a_version(text: str) -> bool:
    """Commit hashes (`26a7439b…`) and dates (`2018-03-19`) appear where versions belong; the client would
    read `a3a4fe84…` as version 3."""
    text = text.strip().lower()
    return bool(re.fullmatch(r"[0-9a-f]{7,40}", text) and re.search(r"[a-f]", text)
                or re.fullmatch(r"\d{4}-\d{2}-\d{2}", text))


def _cpe_range(match: dict, version: str):
    """A CPE match's range; None without an upper bound (it would hold the newest version too) or with a
    bound that isn't a version."""
    if version not in ("*", "-", ""):
        return None if not_a_version(version) else {"exact": version}
    bounds = {BOUNDS[k]: v for k, v in match.items() if k in BOUNDS and v}
    if not any(k.startswith("end") for k in bounds) or any(map(not_a_version, bounds.values())):
        return None
    return bounds


class _Product:
    def __init__(self):
        self.cves = {}
        self.other = 0
        self.mac_evidence = False
        self.mentioned_with_mac = False
        self.domains = Counter()  # site → CVEs that cite it
        self.cited = set()


class _Builder:
    def __init__(self, kev, epss):
        self.kev, self.epss = kev, epss
        self.products = {}

    def product(self, vendor, name):
        return self.products.setdefault((vendor, name), _Product())

    def add(self, cve, vendor, name, ranges, mac_cpe):
        description = platforms.english(cve)
        state = self.product(vendor, name)
        level, score = severity(cve)
        entry = state.cves.setdefault(cve["id"], {
            "id": cve["id"], "ranges": [], "severity": level, "score": score, "exploited": cve["id"] in self.kev,
            "epss": self.epss.get(cve["id"]), "disputed": disputed(cve), "published": cve.get("published", "")[:10]})
        for r in ranges:
            if r not in entry["ranges"]:
                entry["ranges"].append(r)
        mac_text = platforms.mentions_mac(description)
        state.mac_evidence |= mac_cpe or mac_text
        if mac_text and _names(description, vendor, name):
            state.mentioned_with_mac = True
        if cve["id"] not in state.cited:
            state.cited.add(cve["id"])
            state.domains.update({s for s in (site(r.get("url", "")) for r in cve.get("references") or []) if s})

    def add_nvd(self, cve):
        applies = platforms.cve_applies_to_mac(cve)
        description = platforms.english(cve)
        found, other, mac_cpe = {}, set(), set()
        for configuration in cve.get("configurations") or []:
            allowed = platforms.configuration_allows_mac(configuration)
            for node in configuration.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    parts = match.get("criteria", "").split(":")
                    if len(parts) < 11 or parts[2] != "a" or not match.get("vulnerable"):
                        continue
                    key = (parts[3], parts[4])
                    platform = platforms.cpe_platform(parts[10])
                    if not applies or not allowed or platform == "other":
                        other.add(key)
                        continue
                    found.setdefault(key, [])
                    if platform == "mac":
                        mac_cpe.add(key)
                    cpe_range = _cpe_range(match, parts[5])
                    if cpe_range:
                        found[key].append(cpe_range)
        for key, ranges in found.items():
            if not ranges:
                continue
            if platforms.is_other_edition(description, key[1]):
                other.add(key)
                continue
            other.discard(key)
            self.add(cve, key[0], key[1], ranges, key in mac_cpe)
        for key in other - set(found):
            self.product(*key).other += 1

    def index(self):
        """Known products by normalized vendor, after the analysed CVEs are in."""
        self._index = {}
        self._phrases = []
        for vendor, name in self.products:
            self._index.setdefault(normalize.vendor(vendor), []).append((vendor, name))
            product_words = normalize.words(name)
            if product_words:
                self._phrases.append((" ".join(product_words), normalize.words(vendor)[:1], len(product_words) > 1))

    def names_known_product(self, cve) -> bool:
        """The description names an indexed product: by its vendor and product, or by a product name of 2+ words."""
        text = f" {' '.join(normalize.words(platforms.english(cve)))} "
        for phrase, vendor_first, long_name in self._phrases:
            if f" {phrase} " in text and (long_name or (vendor_first and f" {vendor_first[0]} " in text)):
                return True
        return False

    def add_cve_list(self, cve, record):
        """An NVD CVE not analysed yet: products and ranges from the CNA's own record, for products NVD knows."""
        if not record or not platforms.cve_applies_to_mac(cve):
            return
        description = platforms.english(cve)
        for affected in record.get("containers", {}).get("cna", {}).get("affected", []):
            listed = [p.lower() for p in affected.get("platforms") or []]
            if listed and not any(platforms.mentions_mac(p) for p in listed):
                continue
            key = _known(self._index, affected.get("vendor", ""), affected.get("product", ""))
            if not key or platforms.is_other_edition(description, key[1]):
                continue
            ranges = [r for r in map(_cve_list_range, affected.get("versions") or []) if r]
            if ranges:
                self.add(cve, key[0], key[1], ranges, any(platforms.mentions_mac(p) for p in listed))

    def shards(self):
        vendors = {}
        for (vendor, name), state in self.products.items():
            if not state.cves:
                continue
            other_heavy = state.other >= 3 and state.other > len(state.cves)
            vendors.setdefault(vendor, {"aliases": [], "products": {}})["products"][name] = {
                "domains": sorted(state.domains), "mainSites": _main_sites(state.domains), "mentionedWithMac": state.mentioned_with_mac,
                "macPlausible": state.mac_evidence or not other_heavy,
                "cves": sorted(state.cves.values(), key=lambda c: c["id"])}
        _link_aliases(vendors)
        shards = {}
        for vendor, entry in vendors.items():
            own = {normalize.shard(k) for k in {normalize.vendor(vendor)} | set(entry["aliases"])}
            for prefix in own:
                shards.setdefault(prefix, {"vendors": {}})["vendors"][vendor] = entry
            # A product is also filed, alone, under its main site's label (`konghq:insomnia` under `insomnia`):
            # an app's homepage finds it without copying the whole vendor into other shards.
            for name, product in entry["products"].items():
                for prefix in {normalize.shard(k) for k in domain_keys(product.pop("mainSites"))} - own:
                    filed = shards.setdefault(prefix, {"vendors": {}})["vendors"].setdefault(
                        vendor, {"aliases": entry["aliases"], "products": {}})
                    filed["products"][name] = product
        return shards


def _main_sites(domains: Counter) -> list:
    """The sites most of a product's CVEs cite (at most two): its own, not a researcher's blog."""
    if not domains:
        return []
    top = max(domains.values())
    return sorted(d for d, n in domains.items() if n == top)[:2]


def _names(description, vendor, name):
    text = " ".join(normalize.words(description))
    product_words = " ".join(normalize.words(name))
    return bool(product_words) and (f" {product_words} " in f" {text} ")


def _known(index, vendor, product):
    vendor_words = normalize.words(vendor)
    if not vendor_words:
        return None
    candidates = index.get(normalize.vendor(vendor)) or index.get(vendor_words[0]) or []
    product_words = normalize.words(product)
    wanted = {"".join(product_words), "".join(w for w in product_words if w not in vendor_words)} - {""}
    for key in candidates:
        if normalize.vendor(key[1]) in wanted or "".join(normalize.words(key[1])) in wanted:
            return key
    return None


def _cve_list_range(version: dict):
    if version.get("status") != "affected" or version.get("versionType") == "git":
        return None
    if any(not_a_version(version.get(k) or "") for k in ("version", "lessThan", "lessThanOrEqual")):
        return None
    start = (version.get("version") or "").strip()
    if version.get("lessThan") or version.get("lessThanOrEqual"):
        bound = {}
        if start.lower() not in UNSET_VERSIONS:
            bound["startIncluding"] = start
        if version.get("lessThan") and version["lessThan"].lower() not in UNSET_VERSIONS:
            bound["endExcluding"] = version["lessThan"]
        elif version.get("lessThanOrEqual") and version["lessThanOrEqual"].lower() not in UNSET_VERSIONS:
            bound["endIncluding"] = version["lessThanOrEqual"]
        return bound if any(k.startswith("end") for k in bound) else None
    if start.lower() in UNSET_VERSIONS or re.search(r"[<>=*]", start):
        return None
    return {"exact": start}


def _link_aliases(vendors):
    """Vendors whose products of the same name have the same main site are one company (`postman` /
    `getpostman`): each is also filed under the other's key. Any shared reference isn't enough: mailing lists
    and advisories are cited by unrelated vendors of an `http_server`."""
    owners = {}
    for vendor, entry in vendors.items():
        for product in entry["products"].values():
            for domain in product["mainSites"]:
                owners.setdefault(domain, set()).add(vendor)
    seen = {}
    for vendor, entry in vendors.items():
        for name, product in entry["products"].items():
            # A main site of more than two vendors is a host or tracker (drupal.org, bugzilla.redhat.com).
            for domain in (d for d in product["mainSites"] if len(owners[d]) <= 2):
                seen.setdefault(("".join(normalize.words(name)), domain), set()).add(vendor)
    for group in seen.values():
        for vendor in group:
            others = {normalize.vendor(v) for v in group if v != vendor} - {normalize.vendor(vendor)}
            vendors[vendor]["aliases"] = sorted(set(vendors[vendor]["aliases"]) | others)


def build(nvd_items, kev, epss, cve_list) -> dict:
    """Shards by prefix from NVD items (`{"cve": …}`), KEV IDs, EPSS scores and cvelistV5 records by ID (any
    mapping with `get`; one with `prefetch(ids)` is told first which records will be read)."""
    builder = _Builder(kev, epss)
    pending = []
    for item in nvd_items:
        cve = item.get("cve", item)
        if cve.get("vulnStatus") == "Rejected":
            continue
        if cve.get("configurations"):
            builder.add_nvd(cve)
        else:
            pending.append(cve)
    builder.index()
    wanted = [cve for cve in pending if builder.names_known_product(cve)]
    if hasattr(cve_list, "prefetch"):
        cve_list.prefetch([cve["id"] for cve in wanted])
    for cve in wanted:
        builder.add_cve_list(cve, cve_list.get(cve["id"]))
    return builder.shards()


def encode(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def write(shards: dict, out_dir: Path, key_path: Path) -> dict:
    """Writes `shards/<prefix>.json`, `manifest.json` and its signature; returns the manifest."""
    out_dir = Path(out_dir)
    (out_dir / "shards").mkdir(parents=True, exist_ok=True)
    for old in (out_dir / "shards").glob("*.json"):
        old.unlink()
    hashes = {}
    for prefix, shard in sorted(shards.items()):
        data = encode(shard)
        (out_dir / "shards" / f"{prefix}.json").write_bytes(data)
        hashes[prefix] = hashlib.sha256(data).hexdigest()
    manifest = {"schema": 1, "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "shards": hashes}
    data = encode(manifest)
    (out_dir / "manifest.json").write_bytes(data)
    sign.ensure_key(key_path)
    (out_dir / "manifest.sig").write_bytes(sign.sign(data, key_path))
    return manifest
