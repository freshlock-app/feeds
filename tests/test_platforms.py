import json
import unittest
from pathlib import Path

from collector import platforms

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cves"


def cve(name):
    return json.loads((FIXTURES / f"{name}.json").read_text())["cve"]


def description(name):
    return cve(name)["descriptions"][0]["value"]


class CPEPlatformTests(unittest.TestCase):
    def test_mac_spellings(self):
        for sw in ["mac_os", "macos", "mac_os_x", "macos_x", "macosx"]:
            self.assertEqual(platforms.cpe_platform(sw), "mac", sw)

    def test_other_platforms(self):
        for sw in ["windows", "android", "iphone_os", "ios", "ipados", "linux", "wordpress", "joomla", "drupal",
                   "chrome", "firefox", "node.js", "tvos"]:
            self.assertEqual(platforms.cpe_platform(sw), "other", sw)

    def test_unspecified(self):
        self.assertEqual(platforms.cpe_platform("*"), "any")
        self.assertEqual(platforms.cpe_platform("-"), "any")


class AppliesToMacTests(unittest.TestCase):
    def test_kept(self):
        for name in ["CVE-2024-23743", "CVE-2021-31321", "CVE-2023-26818", "zoom-mac", "chrome-desktop", "disputed"]:
            self.assertTrue(platforms.cve_applies_to_mac(cve(name)), name)

    def test_dropped(self):
        for name in ["CVE-2018-15542", "CVE-2019-5455", "zoom-windows", "whatsapp-android", "chrome-android",
                     "wordpress-plugin", "rejected"]:
            self.assertFalse(platforms.cve_applies_to_mac(cve(name)), name)


class EditionTests(unittest.TestCase):
    def test_another_edition_is_the_subject(self):
        self.assertTrue(platforms.is_other_edition(description("CVE-2016-9460"), "nextcloud"))
        self.assertTrue(platforms.is_other_edition(description("CVE-2019-5455"), "nextcloud"))

    def test_the_app_itself_is_the_subject(self):
        self.assertFalse(platforms.is_other_edition(description("CVE-2024-23743"), "notion"))
        self.assertFalse(platforms.is_other_edition(description("chrome-desktop"), "chrome"))
        self.assertFalse(platforms.is_other_edition(description("zoom-mac"), "client"))
        self.assertFalse(platforms.is_other_edition(description("CVE-2021-31321"), "telegram"))


class MentionsMacTests(unittest.TestCase):
    def test_mentions(self):
        self.assertTrue(platforms.mentions_mac(description("CVE-2024-23743")))
        self.assertTrue(platforms.mentions_mac(description("zoom-mac")))
        self.assertFalse(platforms.mentions_mac(description("chrome-desktop")))
        self.assertFalse(platforms.mentions_mac("Fixed a crash in the machine learning module"))


if __name__ == "__main__":
    unittest.main()
