"""VPNGate API client, cache, parser, and fastest-server ranking."""

from __future__ import annotations

import base64
import csv
import io
import time
import urllib.request
from pathlib import Path

from .models import VpnServer

VPNGATE_API_URL = "https://www.vpngate.net/api/iphone/"
CACHE_TTL_SECONDS = 600  # 10 minutes
DEFAULT_CACHE_PATH = Path.home() / ".cache" / "pokonet" / "vpngate_cache.csv"


def fetch_vpngate_csv(
    cache_path: Path = DEFAULT_CACHE_PATH,
    force_refresh: bool = False,
    timeout: int = 15,
) -> str:
    """Fetch VPNGate CSV from local cache or live API."""
    if not force_refresh and cache_path.exists():
        age = time.time() - cache_path.stat().st_mtime
        if age < CACHE_TTL_SECONDS:
            return cache_path.read_text(encoding="utf-8", errors="replace")

    req = urllib.request.Request(
        VPNGATE_API_URL,
        headers={"User-Agent": "pokonet/0.1 (Ubuntu Linux OpenVPN Client)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw_text = resp.read().decode("utf-8", errors="replace")

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(raw_text, encoding="utf-8")
    return raw_text


def _safe_int(value: str, default: int = 0) -> int:
    try:
        return int(value.strip())
    except (ValueError, AttributeError):
        return default


def _safe_ping(value: str) -> int | None:
    v = (value or "").strip()
    if not v or v == "-":
        return None
    try:
        parsed = int(v)
        return parsed if parsed >= 0 else None
    except ValueError:
        return None


def parse_vpngate_csv(csv_text: str) -> list[VpnServer]:
    """Parse raw VPNGate CSV text into a list of VpnServer objects."""
    lines = []
    for line in csv_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("*"):
            continue
        if stripped.startswith("#HostName"):
            lines.append(stripped.lstrip("#"))
            continue
        lines.append(line)

    if not lines:
        return []

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    servers: list[VpnServer] = []

    for row in reader:
        b64_ovpn = (row.get("OpenVPN_ConfigData_Base64") or "").strip()
        if not b64_ovpn:
            continue
        try:
            ovpn_content = base64.b64decode(b64_ovpn).decode("utf-8", errors="replace")
        except Exception:
            continue

        hostname = (row.get("HostName") or "").strip()
        ip = (row.get("IP") or "").strip()
        country_name = (row.get("CountryLong") or "Unknown").strip()
        country_code = (row.get("CountryShort") or "??").strip().upper()
        if not ip:
            continue

        log_type = (row.get("LogType") or "2weeks").strip()
        servers.append(
            VpnServer(
                id=f"vpngate:{hostname or ip}:{ip}",
                source="vpngate",
                hostname=hostname or ip,
                ip=ip,
                country_name=country_name,
                country_code=country_code,
                speed_bps=_safe_int(row.get("Speed", "0")),
                ping_ms=_safe_ping(row.get("Ping", "")),
                score=_safe_int(row.get("Score", "0")),
                uptime_ms=_safe_int(row.get("Uptime", "0")),
                sessions=_safe_int(row.get("NumVpnSessions", "0")),
                ovpn_content=ovpn_content,
                privacy_tier="logged-relay",
                log_policy=f"Logged ({log_type})",
            )
        )

    return rank_servers(servers)


def rank_servers(servers: list[VpnServer]) -> list[VpnServer]:
    """Rank servers fastest & most reliable first."""

    def sort_key(s: VpnServer) -> tuple[float, int, int, int]:
        # Higher speed, lower ping, higher VPNGate score, higher uptime
        ping_penalty = s.ping_ms if s.ping_ms is not None else 9999
        # Composite quality metric: Mbps * 10 - ping_ms * 0.25 + score / 100000
        composite = (s.speed_mbps * 10.0) - (ping_penalty * 0.25) + (s.score / 100_000.0)
        return (composite, s.speed_bps, s.score, s.uptime_ms)

    return sorted(servers, key=sort_key, reverse=True)


def get_vpngate_servers(
    cache_path: Path = DEFAULT_CACHE_PATH,
    force_refresh: bool = False,
) -> list[VpnServer]:
    """Fetch and parse ranked VPNGate servers."""
    csv_text = fetch_vpngate_csv(cache_path=cache_path, force_refresh=force_refresh)
    return parse_vpngate_csv(csv_text)
