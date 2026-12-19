"""Public IP and country lookup using free no-key endpoints."""

from __future__ import annotations

import json
import urllib.request

from .models import IpInfo

IP_ENDPOINTS = (
    "https://ipinfo.io/json",
    "https://ifconfig.co/json",
    "https://api.ipify.org?format=json",
)


def parse_ip_response(url: str, data: dict) -> IpInfo:
    """Normalize JSON payloads from different IP lookup providers."""
    ip = str(data.get("ip") or "").strip()
    if not ip:
        raise ValueError("Missing IP field")

    if "ipinfo.io" in url:
        cc = str(data.get("country") or "??").upper()
        return IpInfo(
            ip=ip,
            country=cc,
            country_code=cc,
            city=str(data.get("city") or ""),
            org=str(data.get("org") or ""),
        )

    if "ifconfig.co" in url:
        return IpInfo(
            ip=ip,
            country=str(data.get("country") or "Unknown"),
            country_code=str(data.get("country_iso") or "??").upper(),
            city=str(data.get("city") or ""),
            org=str(data.get("asn_org") or ""),
        )

    return IpInfo(ip=ip)


def get_public_ip_info(timeout: int = 6) -> IpInfo | None:
    """Return current public IP and country info, or None if unreachable."""
    for url in IP_ENDPOINTS:
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "pokonet/0.1",
                    "Accept": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(payload, dict):
                return parse_ip_response(url, payload)
        except Exception:
            continue
    return None
