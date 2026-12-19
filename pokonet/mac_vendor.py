"""Offline MAC address OUI vendor/brand lookup using Ubuntu's IEEE OUI database."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

OUI_PATHS = (
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/var/lib/ieee-data/oui.txt"),
    Path("/usr/share/misc/oui.txt"),
)

_OUI_LINE_RE = re.compile(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$")


@lru_cache(maxsize=1)
def _load_oui_db() -> dict[str, str]:
    db: dict[str, str] = {}
    for path in OUI_PATHS:
        if not path.is_file():
            continue
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = _OUI_LINE_RE.match(line.strip())
                    if m:
                        prefix = m.group(1).upper()
                        vendor = m.group(2).strip()
                        db[prefix] = vendor
            if db:
                return db
        except OSError:
            continue
    return db


def lookup_mac_vendor(mac: str) -> str:
    """Return manufacturer/brand name for a MAC address, or 'Randomized / Unknown'."""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(cleaned) < 6:
        return "Unknown"

    prefix = cleaned[:6]
    db = _load_oui_db()
    vendor = db.get(prefix)
    if vendor:
        # Trim overly long corporate suffixes for compact UI display
        return vendor[:34]

    # Check locally administered bit (2nd hex char in {2, 6, A, E}) — modern iOS/Android private Wi-Fi MAC
    if cleaned[1] in ("2", "6", "A", "E"):
        return "Private / Randomized MAC"
    return "Unknown"
