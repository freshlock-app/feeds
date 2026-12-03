import subprocess
import tempfile
import unittest
from pathlib import Path

from collector import sign


class SignTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.key = self.dir / "key.pem"

    def verify(self, data, signature):
        (self.dir / "data").write_bytes(data)
        (self.dir / "sig").write_bytes(signature)
        subprocess.run([sign.openssl(), "pkey", "-in", self.key, "-pubout", "-out", self.dir / "pub.pem"], check=True)
        result = subprocess.run([sign.openssl(), "pkeyutl", "-verify", "-pubin", "-inkey", self.dir / "pub.pem",
                                 "-rawin", "-in", self.dir / "data", "-sigfile", self.dir / "sig"], capture_output=True)
        return result.returncode == 0

    def test_a_new_key_is_made_once(self):
        public = sign.ensure_key(self.key)
        self.assertEqual(len(public), 32)
        self.assertEqual(sign.ensure_key(self.key), public)
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)

    def test_signatures_verify(self):
        sign.ensure_key(self.key)
        signature = sign.sign(b"manifest bytes", self.key)
        self.assertEqual(len(signature), 64)
        self.assertTrue(self.verify(b"manifest bytes", signature))
        self.assertFalse(self.verify(b"manifest bytez", signature))


if __name__ == "__main__":
    unittest.main()
