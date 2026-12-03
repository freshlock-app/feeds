import json
import unittest
from pathlib import Path

from collector import sources

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class TrimTests(unittest.TestCase):
    def test_keeps_only_what_the_build_reads(self):
        item = json.loads((FIXTURES / "cves" / "CVE-2024-23743.json").read_text())
        item["cve"]["weaknesses"] = [{"x": 1}]
        item["cve"]["descriptions"].append({"lang": "es", "value": "otro"})
        trimmed = sources.trim(item)["cve"]
        self.assertNotIn("weaknesses", trimmed)
        self.assertEqual([d["lang"] for d in trimmed["descriptions"]], ["en"])
        self.assertEqual(trimmed["references"][0], {"url": "https://github.com/V3x0r/CVE-2024-23743"})
        self.assertEqual(set(trimmed["metrics"]), {"cvssMetricV31"})
        self.assertEqual(trimmed["configurations"], item["cve"]["configurations"])


class MergeTests(unittest.TestCase):
    def test_later_chunks_replace_earlier_records(self):
        a = {"cve": {"id": "CVE-1", "vulnStatus": "Awaiting Analysis"}}
        b = {"cve": {"id": "CVE-2", "vulnStatus": "Analyzed"}}
        a2 = {"cve": {"id": "CVE-1", "vulnStatus": "Analyzed"}}
        merged = sources.merge([[a, b], [a2]])
        self.assertEqual([i["cve"]["vulnStatus"] for i in merged], ["Analyzed", "Analyzed"])



class GitHubHeadersTests(unittest.TestCase):
    def test_the_workflow_token_is_sent_to_the_api(self):
        self.assertEqual(sources.github_headers({"GITHUB_TOKEN": "t0k"}), {"Authorization": "Bearer t0k"})
        self.assertEqual(sources.github_headers({}), {})


class CVEListArchiveTests(unittest.TestCase):
    """The release asset is a zip holding `cves.zip` (cves/<year>/<n>xxx/<id>.json)."""

    def setUp(self):
        import io
        import tempfile
        import zipfile
        self.cache = Path(tempfile.mkdtemp())
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            record = (FIXTURES / "cvelist" / "CVE-2026-200001.json").read_text()
            z.writestr("cves/2026/200xxx/CVE-2026-200001.json", record)
            z.writestr("cves/delta.json", "{}")
        (self.cache / "cvelist").mkdir()
        with zipfile.ZipFile(self.cache / "cvelist" / "all.zip", "w") as outer:
            outer.writestr("cves.zip", inner.getvalue())

    def test_records_are_read_from_the_archive(self):
        records = sources.CVEList(self.cache, offline=True, log=lambda _: None)
        records.prefetch(["CVE-2026-200001", "CVE-2026-200009"])
        self.assertEqual(records.get("CVE-2026-200001")["cveMetadata"]["cveId"], "CVE-2026-200001")
        self.assertIsNone(records.get("CVE-2026-200009"))

    def test_without_an_archive_offline_there_are_no_records(self):
        (self.cache / "cvelist" / "all.zip").unlink()
        records = sources.CVEList(self.cache, offline=True, log=lambda _: None)
        self.assertIsNone(records.get("CVE-2026-200001"))


if __name__ == "__main__":
    unittest.main()
