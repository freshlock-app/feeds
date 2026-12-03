import json
import unittest
from pathlib import Path

from collector import normalize

VECTORS = json.loads((Path(__file__).resolve().parent.parent / "vectors" / "normalize.json").read_text())


class NormalizeTests(unittest.TestCase):
    def test_vendor_vectors(self):
        for raw, expected in VECTORS["vendor"]:
            with self.subTest(raw=raw):
                self.assertEqual(normalize.vendor(raw), expected)

    def test_shard_vectors(self):
        for key, prefix in VECTORS["shard"]:
            with self.subTest(key=key):
                self.assertEqual(normalize.shard(key), prefix)

    def test_words(self):
        self.assertEqual(normalize.words("Visual Studio Code"), ["visual", "studio", "code"])
        self.assertEqual(normalize.words("sublime_text_3"), ["sublime", "text", "3"])


if __name__ == "__main__":
    unittest.main()
