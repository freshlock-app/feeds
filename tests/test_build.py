import json
import unittest
from pathlib import Path

from collector import build, normalize, sources

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture(name):
    return json.loads((FIXTURES / "cves" / f"{name}.json").read_text())


def cvelist(name):
    return json.loads((FIXTURES / "cvelist" / f"{name}.json").read_text())


def synthetic(cve_id, criteria, description, refs=(), status="Analyzed", **bounds):
    """An NVD item with one vulnerable CPE match."""
    match = {"vulnerable": True, "criteria": criteria, **bounds}
    return {"cve": {"id": cve_id, "published": "2026-01-02T00:00:00.000", "vulnStatus": status,
                    "descriptions": [{"lang": "en", "value": description}],
                    "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [match]}]}],
                    "references": [{"url": u} for u in refs], "metrics": {}}}


def unanalysed(cve_id, description):
    return {"cve": {"id": cve_id, "published": "2026-11-30T00:00:00.000", "vulnStatus": "Awaiting Analysis",
                    "descriptions": [{"lang": "en", "value": description}], "references": [], "metrics": {}}}


ALL = ["CVE-2024-23743", "CVE-2018-15542", "CVE-2021-31321", "CVE-2023-26818", "CVE-2016-9460", "CVE-2019-5455",
       "zoom-windows", "zoom-mac", "whatsapp-android", "chrome-android", "chrome-desktop", "wordpress-plugin",
       "rejected", "disputed"]


def find(shards, vendor, product):
    entry = shards.get(normalize.shard(normalize.vendor(vendor)), {"vendors": {}})["vendors"].get(vendor, {})
    return entry.get("products", {}).get(product)


def cve_ids(product):
    return sorted(c["id"] for c in product["cves"]) if product else []


class BuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        items = [fixture(n) for n in ALL] + [
            synthetic("CVE-2026-100001", "cpe:2.3:a:postman:postman:*:*:*:*:*:*:*:*", "Postman before 11.2 leaks tokens.",
                      refs=["https://www.postman.com/trust/"], versionEndExcluding="11.2"),
            synthetic("CVE-2026-100002", "cpe:2.3:a:getpostman:postman:*:*:*:*:*:*:*:*", "Postman 10 leaks tokens.",
                      refs=["https://learning.postman.com/x"], versionStartIncluding="10.0", versionEndIncluding="10.9"),
            synthetic("CVE-2026-100003", "cpe:2.3:a:acme:unbounded:*:*:*:*:*:*:*:*", "Unbounded app has a bug."),
            synthetic("CVE-2026-100004", "cpe:2.3:a:acme_widgets:widget_studio:1.0:*:*:*:*:*:*:*",
                      "Widget Studio 1.0 crashes."),
            synthetic("CVE-2026-100006", "cpe:2.3:a:konghq:kong_gateway:*:*:*:*:*:*:*:*", "Kong Gateway leaks.",
                      refs=["https://konghq.com/a", "https://konghq.com/b", "https://someblog.net/kong"],
                      versionEndExcluding="3.0"),
            synthetic("CVE-2026-100007", "cpe:2.3:a:konghq:kong_gateway:*:*:*:*:*:*:*:*", "Kong Gateway leaks.",
                      refs=["https://konghq.com/c"], versionEndExcluding="3.1"),
            synthetic("CVE-2026-100005", "cpe:2.3:a:konghq:insomnia:*:*:*:*:*:*:*:*", "Insomnia before 9 leaks.",
                      refs=["https://insomnia.rest/changelog", "https://github.com/Kong/insomnia/issues/1"],
                      versionEndExcluding="9.0"),
            unanalysed("CVE-2026-200001", "Notion before 7.1.0 on macOS loads libraries from a writable folder."),
            unanalysed("CVE-2026-200002", "Widget Studio 2.0 crashes on a crafted file."),
            unanalysed("CVE-2026-200003", "Something unknown happens."),
        ]
        kev = sources.parse_kev((FIXTURES / "kev.json").read_bytes())
        epss = sources.parse_epss((FIXTURES / "epss.csv.gz").read_bytes())
        records = {r["cveMetadata"]["cveId"]: r for r in map(cvelist, ["CVE-2026-200001", "CVE-2026-200002"])}
        cls.shards = build.build(items, kev, epss, records)

    def cve(self, vendor, product, cve_id):
        return next(c for c in find(self.shards, vendor, product)["cves"] if c["id"] == cve_id)

    def test_notion_macos_cve(self):
        notion = find(self.shards, "notion", "notion")
        cve = self.cve("notion", "notion", "CVE-2024-23743")
        self.assertEqual(cve["ranges"], [{"endIncluding": "3.1.0"}])
        self.assertTrue(notion["mentionedWithMac"])
        self.assertTrue(notion["macPlausible"])
        self.assertEqual((cve["severity"], cve["score"]), ("LOW", 3.3))
        self.assertEqual(cve["published"], "2024-01-28")

    def test_telegram_keeps_mac_ranges_only(self):
        telegram = find(self.shards, "telegram", "telegram")
        self.assertEqual(cve_ids(telegram), ["CVE-2021-31321", "CVE-2023-26818"])
        self.assertEqual(self.cve("telegram", "telegram", "CVE-2021-31321")["ranges"], [{"endExcluding": "7.1.0"}])
        self.assertEqual(self.cve("telegram", "telegram", "CVE-2023-26818")["ranges"],
                         [{"exact": "9.3.1"}, {"exact": "9.4"}])

    def test_other_platforms_and_editions_are_left_out(self):
        self.assertNotIn("CVE-2019-5455", cve_ids(find(self.shards, "nextcloud", "nextcloud")))
        self.assertNotIn("CVE-2016-9460", cve_ids(find(self.shards, "nextcloud", "nextcloud")))
        self.assertIsNone(find(self.shards, "silkypress", "wp_image_zoom"))
        self.assertNotIn("CVE-2016-5197", cve_ids(find(self.shards, "google", "chrome")))
        self.assertEqual(cve_ids(find(self.shards, "zoom", "meetings")), ["CVE-2021-34409"])
        self.assertIsNone(find(self.shards, "zoom", "screen_sharing"))
        all_ids = {c["id"] for s in self.shards.values() for v in s["vendors"].values()
                   for p in v["products"].values() for c in p["cves"]}
        self.assertNotIn("CVE-1999-1056", all_ids)
        self.assertNotIn("CVE-2021-33907", all_ids)

    def test_exploited_and_epss_are_joined(self):
        chrome = self.cve("google", "chrome", "CVE-2026-130904")
        self.assertTrue(chrome["exploited"])
        self.assertEqual(chrome["epss"], 0.01234)
        notion = self.cve("notion", "notion", "CVE-2024-23743")
        self.assertFalse(notion["exploited"])
        self.assertEqual(notion["epss"], 0.00042)

    def test_severity_falls_back_to_older_cvss(self):
        self.assertEqual(self.cve("google", "chrome", "CVE-2026-130904")["severity"], "MEDIUM")
        disputed = self.cve("symantec", "norton_antivirus", "CVE-2002-1774")
        self.assertEqual(disputed["severity"], "HIGH")
        self.assertEqual(disputed["score"], 7.5)
        self.assertTrue(disputed["disputed"])
        self.assertFalse(self.cve("google", "chrome", "CVE-2026-130904")["disputed"])

    def test_unbounded_matches_give_no_ranges(self):
        self.assertIsNone(find(self.shards, "acme", "unbounded"))

    def test_unanalysed_cves_take_ranges_from_the_cve_list(self):
        cve = self.cve("notion", "notion", "CVE-2026-200001")
        self.assertEqual(cve["ranges"], [{"endExcluding": "7.1.0"}])
        widget = self.cve("acme_widgets", "widget_studio", "CVE-2026-200002")
        self.assertEqual(widget["ranges"], [{"exact": "2.0"}])
        all_ids = {c["id"] for s in self.shards.values() for v in s["vendors"].values()
                   for p in v["products"].values() for c in p["cves"]}
        self.assertNotIn("CVE-2026-200003", all_ids)

    def test_vendors_sharing_a_product_and_a_domain_are_aliases(self):
        postman = self.shards[normalize.shard("postman")]["vendors"]
        self.assertIn("postman", postman)
        self.assertIn("getpostman", postman)
        self.assertEqual(postman["getpostman"]["aliases"], ["postman"])
        self.assertEqual(postman["postman"]["aliases"], ["getpostman"])
        self.assertIn("postman", self.shards[normalize.shard("getpostman")]["vendors"])

    def test_products_are_also_filed_under_their_main_site(self):
        full = self.shards[normalize.shard("konghq")]["vendors"]["konghq"]
        self.assertEqual(sorted(full["products"]), ["insomnia", "kong_gateway"])
        filed = self.shards[normalize.shard("insomnia")]["vendors"]["konghq"]
        self.assertEqual(sorted(filed["products"]), ["insomnia"])

    def test_a_stray_reference_site_files_nothing(self):
        stray = self.shards.get(normalize.shard("someblog"), {"vendors": {}})["vendors"]
        self.assertNotIn("konghq", stray)
        self.assertEqual(find(self.shards, "konghq", "insomnia")["domains"],
                         ["github.com/kong/insomnia", "insomnia.rest"])

    def test_every_vendor_lands_in_its_shard(self):
        for prefix, shard in self.shards.items():
            for vendor, entry in shard["vendors"].items():
                keys = {normalize.vendor(vendor)} | set(entry["aliases"]) | {
                    k for p in entry["products"].values() for k in build.domain_keys(p["domains"])}
                # (a product filed under its main site carries all its domains: the main one is among them)
                self.assertIn(prefix, {normalize.shard(k) for k in keys}, vendor)


class SiteTests(unittest.TestCase):
    def test_vendors_own_advisory_sites_count(self):
        self.assertEqual(build.site("https://msrc.microsoft.com/update-guide/CVE-1"), "microsoft.com")
        self.assertEqual(build.site("https://www.oracle.com/security-alerts/cpujan2026.html"), "oracle.com")

    def test_aggregators_and_code_host_roots_do_not(self):
        self.assertEqual(build.site("https://nvd.nist.gov/vuln/detail/CVE-1"), "")
        self.assertEqual(build.site("https://github.com/advisories"), "")
        self.assertEqual(build.site("https://github.com/Kong/insomnia/issues/1"), "github.com/kong/insomnia")

    def test_country_second_levels_keep_the_company_label(self):
        self.assertEqual(build.site("https://www.acme.co.uk/security"), "acme.co.uk")
        self.assertEqual(build.site("https://shop.example.com.au/"), "example.com.au")
        self.assertEqual(build.domain_keys(["acme.co.uk"]), {"acme"})

    def test_hosting_platforms_say_nothing_about_who_makes_a_product(self):
        for url in ["https://foo.readthedocs.io/en/latest/", "https://bar.wordpress.com/post",
                    "https://x.gitbook.io/", "https://y.netlify.app/", "https://sites.google.com/view/z"]:
            self.assertEqual(build.site(url), "", url)


class RangeTests(unittest.TestCase):
    def test_a_range_without_an_end_is_dropped(self):
        self.assertIsNone(build._cpe_range({"versionStartIncluding": "2.12"}, "*"))
        self.assertEqual(build._cpe_range({"versionStartIncluding": "2.12", "versionEndExcluding": "3.0"}, "*"),
                         {"startIncluding": "2.12", "endExcluding": "3.0"})

    def test_commit_hashes_and_dates_are_not_versions(self):
        self.assertIsNone(build._cpe_range({"versionEndIncluding": "a3a4fe8412c0f0bd8c1a72e1b4f5b9c3a1d2e3f4"}, "*"))
        self.assertIsNone(build._cpe_range({"versionEndExcluding": "26a7439b"}, "*"))
        self.assertIsNone(build._cpe_range({"versionEndExcluding": "2018-03-19"}, "*"))
        self.assertIsNone(build._cpe_range({}, "1f2e3d4c5b6a"))
        self.assertEqual(build._cpe_range({"versionEndExcluding": "1.2.3b"}, "*"), {"endExcluding": "1.2.3b"})
        self.assertIsNone(build._cve_list_range({"status": "affected", "version": "0", "lessThan": "deadbeef1",
                                                 "versionType": "git"}))
        self.assertIsNone(build._cve_list_range({"status": "affected", "version": "0", "lessThan": "9f86d081"}))


class AliasTests(unittest.TestCase):
    def test_a_shared_side_reference_makes_no_alias(self):
        def cve(n, vendor, site):
            return synthetic(f"CVE-2026-4000{n}", f"cpe:2.3:a:{vendor}:http_server:*:*:*:*:*:*:*:*", "HTTP Server bug.",
                             refs=[f"https://{site}/a", "https://lists.example-list.org/x"] if n % 3 == 0
                             else [f"https://{site}/a"], versionEndExcluding="2.0")
        items = [cve(n, "acme", "acme.com") for n in range(3)] + [cve(n, "zenith", "zenith.com") for n in range(3, 6)]
        shards = build.build(items, set(), {}, {})
        self.assertEqual(find(shards, "acme", "http_server") is not None, True)
        self.assertEqual(shards[normalize.shard("acme")]["vendors"]["acme"]["aliases"], [])
        self.assertEqual(shards[normalize.shard("zenith")]["vendors"]["zenith"]["aliases"], [])


    def test_a_site_many_vendors_share_is_a_host_not_a_company(self):
        items = [synthetic(f"CVE-2026-4100{n}", f"cpe:2.3:a:{v}:views:*:*:*:*:*:*:*:*", "Views module bug.",
                           refs=["https://www.drupal.org/sa-contrib"], versionEndExcluding="2.0")
                 for n, v in enumerate(["drupal", "earlmiles", "merlinofchaos"])]
        shards = build.build(items, set(), {}, {})
        self.assertEqual(shards[normalize.shard("drupal")]["vendors"]["drupal"]["aliases"], [])


class RecordingRecords(dict):
    def __init__(self, records):
        super().__init__(records)
        self.asked = []

    def get(self, key, default=None):
        self.asked.append(key)
        return super().get(key, default)


class CVEListLookupTests(unittest.TestCase):
    def test_only_cves_naming_a_known_product_are_looked_up(self):
        records = RecordingRecords({"CVE-2026-200001": cvelist("CVE-2026-200001")})
        build.build([fixture("CVE-2024-23743"),
                     unanalysed("CVE-2026-200001", "Notion before 7.1.0 on macOS loads libraries."),
                     unanalysed("CVE-2026-200003", "Something unknown happens.")], set(), {}, records)
        self.assertEqual(records.asked, ["CVE-2026-200001"])


class MacPlausibleTests(unittest.TestCase):
    def test_a_phone_product_is_not_plausible(self):
        items = [synthetic(f"CVE-2026-3000{i}", "cpe:2.3:a:acme:phone:*:*:*:*:*:android:*:*", "Phone for Android bug.",
                           versionEndExcluding="2.0") for i in range(4)]
        items.append(synthetic("CVE-2026-30009", "cpe:2.3:a:acme:phone:*:*:*:*:*:*:*:*", "Phone bug.",
                               versionEndExcluding="2.0"))
        phone = find(build.build(items, set(), {}, {}), "acme", "phone")
        self.assertFalse(phone["macPlausible"])
        self.assertFalse(phone["mentionedWithMac"])


class SourcesParsingTests(unittest.TestCase):
    def test_kev(self):
        self.assertEqual(sources.parse_kev((FIXTURES / "kev.json").read_bytes()), {"CVE-2026-130904", "CVE-2021-44228"})

    def test_epss(self):
        self.assertEqual(sources.parse_epss((FIXTURES / "epss.csv.gz").read_bytes()),
                         {"CVE-2024-23743": 0.00042, "CVE-2026-130904": 0.01234})


if __name__ == "__main__":
    unittest.main()
