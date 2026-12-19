"""Data models for pokonet."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class VpnServer:
    """Represents a connectable OpenVPN server (VPNGate or custom .ovpn)."""

    id: str
    source: str  # "vpngate" | "custom"
    hostname: str
    ip: str
    country_name: str
    country_code: str
    speed_bps: int = 0
    ping_ms: int | None = None
    score: int = 0
    uptime_ms: int = 0
    sessions: int = 0
    ovpn_content: str = ""
    ovpn_path: str | None = None
    auth_file: str | None = None
    privacy_tier: str = "custom"  # "no-logs" | "custom" | "logged-relay"
    log_policy: str = "Custom .ovpn"

    @property
    def speed_mbps(self) -> float:
        return self.speed_bps / 1_000_000.0 if self.speed_bps > 0 else 0.0

    @property
    def display_label(self) -> str:
        parts = [f"[{self.country_code}] {self.hostname}"]
        if self.source == "vpngate":
            speed = f"{self.speed_mbps:.1f} Mbps" if self.speed_bps else "N/A"
            ping = f"{self.ping_ms} ms" if self.ping_ms is not None else "N/A"
            parts.append(f"({speed}, ping {ping}, VPNGate — {self.log_policy})")
        else:
            parts.append(f"({self.log_policy})")
        return " ".join(parts)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "hostname": self.hostname,
            "ip": self.ip,
            "country_name": self.country_name,
            "country_code": self.country_code,
            "speed_mbps": round(self.speed_mbps, 2),
            "ping_ms": self.ping_ms,
            "privacy_tier": self.privacy_tier,
            "log_policy": self.log_policy,
        }


@dataclass
class IpInfo:
    """Public IP and geolocation summary."""

    ip: str
    country: str = "Unknown"
    country_code: str = "??"
    city: str = ""
    org: str = ""

    def format_one_line(self) -> str:
        loc_parts = [p for p in (self.city, self.country) if p and p != "Unknown"]
        loc = ", ".join(loc_parts) if loc_parts else self.country
        cc = f" [{self.country_code}]" if self.country_code and self.country_code != "??" else ""
        org = f" — {self.org}" if self.org else ""
        return f"{self.ip} ({loc}{cc}){org}"


@dataclass
class CountrySummary:
    """Aggregated info for a country across available servers."""

    country_code: str
    country_name: str
    server_count: int
    top_speed_mbps: float
    best_ping_ms: int | None
    sources: list[str]


@dataclass
class ConnectionState:
    """Persisted state of the active OpenVPN process."""

    connected: bool
    pid: int | None = None
    server: dict[str, Any] | None = None
    started_at: float | None = None
    log_path: str | None = None
    config_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ConnectionState":
        return cls(
            connected=bool(data.get("connected", False)),
            pid=data.get("pid"),
            server=data.get("server"),
            started_at=data.get("started_at"),
            log_path=data.get("log_path"),
            config_path=data.get("config_path"),
        )
