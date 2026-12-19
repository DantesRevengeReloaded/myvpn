"""Loader for user-supplied custom .ovpn configs (e.g. Proton VPN Free)."""

from __future__ import annotations

import re
from pathlib import Path

from .models import VpnServer

REPO_CONFIGS_DIR = Path(__file__).resolve().parent.parent / "configs"
USER_CONFIGS_DIR = Path.home() / ".config" / "pokonet" / "configs"

COUNTRY_CODE_MAP: dict[str, str] = {
    "US": "United States",
    "UK": "United Kingdom",
    "GB": "United Kingdom",
    "NL": "Netherlands",
    "JP": "Japan",
    "DE": "Germany",
    "FR": "France",
    "CA": "Canada",
    "AU": "Australia",
    "CH": "Switzerland",
    "SE": "Sweden",
    "NO": "Norway",
    "RO": "Romania",
    "PL": "Poland",
    "SG": "Singapore",
    "KR": "South Korea",
    "IT": "Italy",
    "ES": "Spain",
    "BR": "Brazil",
    "IN": "India",
    "GR": "Greece",
    "FI": "Finland",
    "AT": "Austria",
    "BE": "Belgium",
    "CZ": "Czech Republic",
    "IE": "Ireland",
    "MX": "Mexico",
    "TH": "Thailand",
    "VN": "Vietnam",
    "TW": "Taiwan",
    "HK": "Hong Kong",
}


def infer_country_from_filename(filename: str) -> tuple[str, str]:
    """Infer (country_code, country_name) from an .ovpn filename.

    Handles common patterns like:
    - us-free-01.protonvpn.udp.ovpn -> ("US", "United States")
    - nl-free-12.protonvpn.tcp.ovpn -> ("NL", "Netherlands")
    - JP_Tokyo_01.ovpn -> ("JP", "Japan")
    - germany-frankfurt.ovpn -> ("DE", "Germany")
    """
    stem = Path(filename).stem
    lower = stem.lower()

    # Check full country names first
    for code, name in COUNTRY_CODE_MAP.items():
        if name.lower().replace(" ", "") in lower.replace("-", "").replace("_", ""):
            norm_code = "GB" if code == "UK" else code
            return norm_code, name

    # Check leading or delimited 2-letter country code
    tokens = re.split(r"[^a-zA-Z0-9]+", stem)
    for token in tokens[:3]:
        up = token.upper()
        if len(up) == 2 and up in COUNTRY_CODE_MAP:
            norm_code = "GB" if up == "UK" else up
            return norm_code, COUNTRY_CODE_MAP[up]

    return "CU", "Custom"


def _extract_remote_ip(ovpn_content: str) -> str:
    for line in ovpn_content.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("remote "):
            parts = stripped.split()
            if len(parts) >= 2:
                return parts[1]
    return "custom"


def _find_auth_file(ovpn_path: Path) -> str | None:
    """Find per-file <stem>.auth or shared auth.txt in the same folder."""
    per_file = ovpn_path.with_suffix(".auth")
    if per_file.is_file():
        return str(per_file)
    shared = ovpn_path.parent / "auth.txt"
    if shared.is_file():
        return str(shared)
    return None


def load_custom_servers(search_dirs: list[Path] | None = None) -> list[VpnServer]:
    """Discover all custom .ovpn files in configured directories."""
    dirs = search_dirs if search_dirs is not None else [REPO_CONFIGS_DIR, USER_CONFIGS_DIR]
    servers: list[VpnServer] = []
    seen_paths: set[Path] = set()

    for directory in dirs:
        if not directory.is_dir():
            continue
        for ovpn_path in sorted(directory.rglob("*.ovpn")):
            resolved = ovpn_path.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)

            try:
                content = ovpn_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            country_code, country_name = infer_country_from_filename(ovpn_path.name)
            remote = _extract_remote_ip(content)
            auth_file = _find_auth_file(ovpn_path)
            is_proton = "protonvpn" in ovpn_path.name.lower() or "protonvpn" in content.lower()
            privacy_tier = "no-logs" if is_proton else "custom"
            log_policy = (
                "Audited No-Logs (Proton VPN)" if is_proton else "Private / Custom .ovpn"
            )

            servers.append(
                VpnServer(
                    id=f"custom:{ovpn_path.stem}",
                    source="custom",
                    hostname=ovpn_path.stem,
                    ip=remote,
                    country_name=country_name,
                    country_code=country_code,
                    speed_bps=0,
                    ping_ms=None,
                    score=0,
                    ovpn_content=content,
                    ovpn_path=str(resolved),
                    auth_file=auth_file,
                    privacy_tier=privacy_tier,
                    log_policy=log_policy,
                )
            )

    return servers
