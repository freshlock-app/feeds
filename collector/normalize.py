"""Vendor-name normalization shared with the Freshlock client (`VendorKey.normalize`).

Both sides are tested against `feeds/vectors/normalize.json`: change them together.
"""
import hashlib
import re
import unicodedata

# Trailing words dropped from a company name ("Notion Labs, Incorporated" → "notionlabs").
LEGAL_SUFFIXES = {"inc", "incorporated", "llc", "ltd", "limited", "gmbh", "sarl", "sa", "ag", "corp",
                  "corporation", "co", "bv", "oy", "ab", "as", "srl", "pty", "plc"}


def words(text: str) -> list:
    """Lowercase ASCII words: accents folded, split on anything but letters and digits."""
    ascii_text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.findall(r"[a-z0-9]+", ascii_text)


def vendor(text: str) -> str:
    """A company or vendor name as one key: words without trailing legal suffixes, joined."""
    parts = words(text)
    while len(parts) > 1 and parts[-1] in LEGAL_SUFFIXES:
        parts.pop()
    return "".join(parts)


def shard(key: str) -> str:
    """The shard a normalized vendor key lives in: the first two hex digits of its SHA-256."""
    return hashlib.sha256(key.encode()).hexdigest()[:2]
