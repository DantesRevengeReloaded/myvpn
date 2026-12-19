"""Domain history tracking, active app connections, and LAN intruder watchlist."""

from __future__ import annotations

import json
import re
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

DEFAULT_HISTORY_PATH = Path.home() / ".local" / "share" / "pokonet" / "domain_history.json"
DEFAULT_WATCHLIST_PATH = Path.home() / ".config" / "pokonet" / "known_devices.json"
MAX_HISTORY_ENTRIES = 5000


@dataclass
class DomainVisit:
    """Aggregated record of a queried domain."""

    domain: str
    first_seen: str
    last_seen: str
    hits: int = 1
    last_ip: str = ""


@dataclass
class AppConnection:
    """An active outbound/established socket connection on this PC."""

    protocol: str
    process: str
    pid: str
    local_addr: str
    remote_addr: str
    remote_port: str


@dataclass
class KnownDevice:
    """A LAN device tracked in the intruder-detection watchlist."""

    mac: str
    nickname: str = ""
    trusted: bool = False
    first_seen: str = ""
    last_seen: str = ""
    last_ip: str = ""


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ----------------------------------------------------------------------
# Domain History Store & `resolvectl monitor` Parser
# ----------------------------------------------------------------------
_DOMAIN_RE = re.compile(r"\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{1,63})+)\b")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def parse_resolvectl_monitor_line(line: str) -> tuple[str | None, str]:
    """Extract (domain, resolved_ip) from a `resolvectl monitor` output line.

    Examples:
      "→ Q: example.com IN A"
      "← S: success"
      "← A: example.com IN A 93.184.216.34"
    """
    stripped = line.strip()
    if not stripped:
        return None, ""

    # Query line: "→ Q: www.youtube.com IN A" or "Q: www.youtube.com IN AAAA"
    if "Q:" in stripped or "A:" in stripped:
        after = stripped.split(":", 1)[1].strip()
        parts = after.split()
        if not parts:
            return None, ""
        candidate = parts[0].rstrip(".").lower()
        # Ignore reverse-DNS arpa lookups and localhost
        if (
            "." not in candidate
            or candidate.endswith(".arpa")
            or candidate.endswith(".local")
            or candidate == "localhost"
        ):
            return None, ""
        if not _DOMAIN_RE.fullmatch(candidate):
            return None, ""
        ip_match = _IPV4_RE.search(after)
        return candidate, (ip_match.group(1) if ip_match else "")

    return None, ""


class DomainHistoryStore:
    """Persistent, searchable history of queried domains (no packet payloads)."""

    def __init__(self, path: Path = DEFAULT_HISTORY_PATH) -> None:
        self.path = path
        self._records: dict[str, DomainVisit] = {}
        self.load()

    def load(self) -> None:
        self._records.clear()
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                for item in raw:
                    dom = str(item.get("domain") or "").strip().lower()
                    if dom:
                        self._records[dom] = DomainVisit(
                            domain=dom,
                            first_seen=str(item.get("first_seen") or ""),
                            last_seen=str(item.get("last_seen") or ""),
                            hits=int(item.get("hits") or 1),
                            last_ip=str(item.get("last_ip") or ""),
                        )
        except Exception:
            pass

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        entries = sorted(
            self._records.values(), key=lambda r: r.last_seen, reverse=True
        )[:MAX_HISTORY_ENTRIES]
        self.path.write_text(
            json.dumps([asdict(e) for e in entries], indent=2),
            encoding="utf-8",
        )

    def record(self, domain: str, ip: str = "", timestamp: str | None = None) -> DomainVisit:
        dom = domain.strip().lower().rstrip(".")
        ts = timestamp or _now_str()
        existing = self._records.get(dom)
        if existing:
            existing.last_seen = ts
            existing.hits += 1
            if ip:
                existing.last_ip = ip
            return existing
        visit = DomainVisit(
            domain=dom,
            first_seen=ts,
            last_seen=ts,
            hits=1,
            last_ip=ip,
        )
        self._records[dom] = visit
        return visit

    def list_visits(self, search: str = "", limit: int = 500) -> list[DomainVisit]:
        q = search.strip().lower()
        items = list(self._records.values())
        if q:
            items = [v for v in items if q in v.domain or q in v.last_ip]
        items.sort(key=lambda r: r.last_seen, reverse=True)
        return items[:limit]

    def clear(self) -> None:
        self._records.clear()
        self.save()


# ----------------------------------------------------------------------
# Active App Connections (`ss -tunp`, no root needed)
# ----------------------------------------------------------------------
_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def _split_addr_port(endpoint: str) -> tuple[str, str]:
    ep = endpoint.strip()
    if ep.startswith("[") and "]:" in ep:
        host, port = ep[1:].rsplit("]:", 1)
        return host, port
    if ":" in ep:
        host, port = ep.rsplit(":", 1)
        return host, port
    return ep, ""


def parse_ss_output(raw: str) -> list[AppConnection]:
    """Parse `ss -tunp` stdout into active outbound AppConnection entries."""
    conns: list[AppConnection] = []
    for line in raw.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        proto = parts[0].upper()
        state = parts[1].upper()
        if state != "ESTAB":
            continue
        local_ep = parts[4]
        peer_ep = parts[5]
        proc_col = " ".join(parts[6:]) if len(parts) > 6 else ""

        peer_host, peer_port = _split_addr_port(peer_ep)
        # Skip loopback-only internal IPC
        if peer_host in ("127.0.0.1", "::1", "0.0.0.0") or peer_host.startswith("127."):
            continue

        proc_name = "system"
        pid = "-"
        m = _PROC_RE.search(proc_col)
        if m:
            proc_name = m.group(1)
            pid = m.group(2)

        conns.append(
            AppConnection(
                protocol=proto,
                process=proc_name,
                pid=pid,
                local_addr=local_ep,
                remote_addr=peer_host,
                remote_port=peer_port,
            )
        )
    return conns


def get_active_app_connections() -> list[AppConnection]:
    """Return active non-loopback TCP/UDP connections on this PC."""
    try:
        proc = subprocess.run(
            ["ss", "-tunp"],
            capture_output=True,
            text=True,
            timeout=4.0,
        )
        return parse_ss_output(proc.stdout or "")
    except Exception:
        return []


# ----------------------------------------------------------------------
# LAN Trusted Device Watchlist & Intruder Detection
# ----------------------------------------------------------------------
class DeviceWatchlist:
    """Tracks known vs. unknown/intruder MAC addresses on the local network."""

    def __init__(self, path: Path = DEFAULT_WATCHLIST_PATH) -> None:
        self.path = path
        self._devices: dict[str, KnownDevice] = {}
        self.load()

    def load(self) -> None:
        self._devices.clear()
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for mac, item in raw.items():
                    norm = mac.strip().lower()
                    if norm:
                        self._devices[norm] = KnownDevice(
                            mac=norm,
                            nickname=str(item.get("nickname") or ""),
                            trusted=bool(item.get("trusted", False)),
                            first_seen=str(item.get("first_seen") or ""),
                            last_seen=str(item.get("last_seen") or ""),
                            last_ip=str(item.get("last_ip") or ""),
                        )
        except Exception:
            pass

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {mac: asdict(dev) for mac, dev in self._devices.items()}
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def observe(
        self, mac: str, ip: str = "", auto_trust: bool = False, default_name: str = ""
    ) -> KnownDevice | None:
        norm = mac.strip().lower()
        if not norm or norm == "-":
            return None
        ts = _now_str()
        existing = self._devices.get(norm)
        if existing:
            existing.last_seen = ts
            if ip:
                existing.last_ip = ip
            if auto_trust and not existing.trusted:
                existing.trusted = True
            return existing
        dev = KnownDevice(
            mac=norm,
            nickname=default_name,
            trusted=auto_trust,
            first_seen=ts,
            last_seen=ts,
            last_ip=ip,
        )
        self._devices[norm] = dev
        return dev

    def set_trusted(self, mac: str, trusted: bool, nickname: str | None = None) -> KnownDevice:
        norm = mac.strip().lower()
        ts = _now_str()
        dev = self._devices.get(norm)
        if not dev:
            dev = KnownDevice(
                mac=norm,
                nickname=nickname or "",
                trusted=trusted,
                first_seen=ts,
                last_seen=ts,
            )
            self._devices[norm] = dev
        else:
            dev.trusted = trusted
            if nickname is not None:
                dev.nickname = nickname
            dev.last_seen = ts
        self.save()
        return dev

    def get(self, mac: str) -> KnownDevice | None:
        return self._devices.get(mac.strip().lower())
