"""Which CVEs can concern a Mac app, and which describe another edition of the product.

A CVE is dropped only on positive evidence (a non-Mac platform named in its CPEs or its text); a CVE
that names no platform is kept, since most desktop-app CVEs apply to every platform.
"""
import re

MAC_SW = {"mac_os", "macos", "mac_os_x", "macos_x", "macosx", "osx", "mac"}
ANY_SW = {"*", "-", ""}
# Operating-system CPEs (part `o`) an application configuration may be ANDed with.
MAC_OS_PRODUCTS = {"mac_os", "macos", "mac_os_x", "macos_x", "mac_os_x_server"}

MAC_TEXT = re.compile(r"\b(mac ?os(?: ?x)?|os ?x|mac)\b", re.IGNORECASE)
OTHER_PLATFORM_TEXT = [
    re.compile(r"\b(?:for|on) (?:microsoft )?(?:windows|android|ios|iphone|ipad|ipados|linux)\b", re.IGNORECASE),
    re.compile(r"\b(?:android|ios|iphone|ipad) (?:app|application|client)\b", re.IGNORECASE),
]
EDITION_WORDS = r"(?:server|android|ios|iphone|ipad|web|mail|plugin|extension|mobile)"
DESKTOP_TEXT = re.compile(r"\b(?:desktop|mac ?os(?: ?x)?|os ?x|mac)\b", re.IGNORECASE)


def cpe_platform(target_sw: str) -> str:
    """`mac`, `any` (not specified) or `other` for a CPE's `target_sw` field."""
    sw = target_sw.lower()
    if sw in MAC_SW:
        return "mac"
    if sw in ANY_SW:
        return "any"
    return "other"


def mentions_mac(description: str) -> bool:
    return bool(MAC_TEXT.search(description))


def _os_platform(criteria: str) -> str:
    parts = criteria.split(":")
    if len(parts) < 5 or parts[2] != "o":
        return "any"
    return "mac" if parts[3] == "apple" and parts[4] in MAC_OS_PRODUCTS else "other"


def configuration_allows_mac(configuration: dict) -> bool:
    apps, systems = [], []
    for node in configuration.get("nodes", []):
        for match in node.get("cpeMatch", []):
            criteria = match.get("criteria", "")
            parts = criteria.split(":")
            if len(parts) < 11:
                continue
            if parts[2] == "a" and match.get("vulnerable"):
                apps.append(cpe_platform(parts[10]))
            elif parts[2] == "o" and not match.get("vulnerable"):
                systems.append(_os_platform(criteria))
    if not apps:
        return False
    app_ok = any(p != "other" for p in apps)
    # `AND` with operating systems: one of them must be the Mac (or unspecified).
    os_ok = configuration.get("operator") != "AND" or not systems or any(p != "other" for p in systems)
    return app_ok and os_ok


def cve_applies_to_mac(cve: dict) -> bool:
    if cve.get("vulnStatus") == "Rejected":
        return False
    configurations = cve.get("configurations") or []
    if configurations and not any(configuration_allows_mac(c) for c in configurations):
        return False
    text = english(cve)
    if any(p.search(text) for p in OTHER_PLATFORM_TEXT) and not mentions_mac(text):
        return False
    return True


def is_other_edition(description: str, product: str) -> bool:
    """The description's subject is another edition of the product ("Nextcloud Server …", "Nextcloud Android
    app …") and the text doesn't name the desktop app or the Mac."""
    first = re.split(r"(?<=[.!?])\s", description, maxsplit=1)[0]
    name = r"\s+".join(re.escape(w) for w in re.findall(r"[a-z0-9]+", product.lower().replace("_", " ")))
    if not name or not re.search(rf"\b{name}\s+{EDITION_WORDS}\b", first, re.IGNORECASE):
        return False
    return not DESKTOP_TEXT.search(description)


def english(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""
