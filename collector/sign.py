"""Ed25519 signing of the manifest with the `openssl` command (OpenSSL 3 or later; LibreSSL can't)."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def openssl() -> str:
    """`FRESHLOCK_OPENSSL`, else the first `openssl` on PATH that isn't macOS's LibreSSL."""
    if os.environ.get("FRESHLOCK_OPENSSL"):
        return os.environ["FRESHLOCK_OPENSSL"]
    for candidate in ["/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", shutil.which("openssl") or ""]:
        if candidate and Path(candidate).exists():
            version = subprocess.run([candidate, "version"], capture_output=True, text=True).stdout
            if version.startswith("OpenSSL"):
                return candidate
    raise RuntimeError("OpenSSL 3 or later is needed (brew install openssl)")


def ensure_key(path) -> bytes:
    """Creates the private key at `path` (mode 600) unless it exists; returns the raw 32-byte public key."""
    path = Path(path).expanduser()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        old = os.umask(0o077)
        try:
            subprocess.run([openssl(), "genpkey", "-algorithm", "ed25519", "-out", str(path)], check=True)
        finally:
            os.umask(old)
        path.chmod(0o600)
    der = subprocess.run([openssl(), "pkey", "-in", str(path), "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return der[-32:]


def sign(data: bytes, key_path) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        source, signature = Path(tmp) / "data", Path(tmp) / "sig"
        source.write_bytes(data)
        subprocess.run([openssl(), "pkeyutl", "-sign", "-inkey", str(Path(key_path).expanduser()), "-rawin",
                        "-in", str(source), "-out", str(signature)], check=True)
        return signature.read_bytes()
