#!/usr/bin/env python3
"""Lightweight LAN DNS forwarding logger & ad/domain blocker for PokoNet.

Binds exclusively to the host's private LAN IPv4 address on UDP/53 so it never
conflicts with systemd-resolved (127.0.0.53) and is never exposed to the public
internet. Forwards raw DNS packets untouched to upstream (1.1.1.1 / 9.9.9.9)
so phones, smart-home devices, and apps work with zero breakage, while supporting
live-reloading ad/tracker blocking and custom domain blocking.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import pwd
import signal
import socket
import sys
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

UPSTREAM_SERVERS = (("1.1.1.1", 53), ("9.9.9.9", 53))
DEFAULT_LAN_HISTORY_PATH = (
    Path.home() / ".local" / "share" / "pokonet" / "lan_domain_history.json"
)
DEFAULT_BLOCKLIST_PATH = Path.home() / ".config" / "pokonet" / "blocklist.json"
MAX_LAN_ENTRIES = 10000

# Curated, zero-breakage ad, tracker & telemetry domains (exact + subdomains)
BUILTIN_AD_DOMAINS: frozenset[str] = frozenset(
    {
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "pagead2.googlesyndication.com",
        "google-analytics.com",
        "ssl.google-analytics.com",
        "analytics.google.com",
        "amazon-adsystem.com",
        "aax.amazon-adsystem.com",
        "pixel.facebook.com",
        "an.facebook.com",
        "ads.facebook.com",
        "analytics.tiktok.com",
        "ads.tiktok.com",
        "ads-sg.tiktok.com",
        "ads.twitter.com",
        "ads-api.twitter.com",
        "ads.reddit.com",
        "events.redditmedia.com",
        "ads.pinterest.com",
        "ads.linkedin.com",
        "ads.yahoo.com",
        "taboola.com",
        "outbrain.com",
        "criteo.com",
        "criteo.net",
        "rubiconproject.com",
        "pubmatic.com",
        "openx.net",
        "adnxs.com",
        "moatads.com",
        "scorecardresearch.com",
        "quantserve.com",
        "chartbeat.com",
        "hotjar.com",
        "mixpanel.com",
        "segment.io",
        "amplitude.com",
        "appsflyer.com",
        "adjust.com",
        "branch.io",
        "telemetry.microsoft.com",
        "vortex.data.microsoft.com",
        "watson.telemetry.microsoft.com",
        "metrics.icloud.com",
        "iadsdk.apple.com",
        "unityads.unity3d.com",
        "applovin.com",
        "vungle.com",
        "ironsrc.com",
    }
)


@dataclass
class LanDomainVisit:
    """Aggregated record of a domain queried by a specific LAN device IP."""

    client_ip: str
    domain: str
    first_seen: str
    last_seen: str
    hits: int = 1
    blocked: bool = False


def parse_dns_question_domain(packet: bytes) -> str | None:
    """Extract the queried domain name (QNAME) from a raw DNS UDP packet."""
    if len(packet) < 13:
        return None
    idx = 12
    labels: list[str] = []
    max_len = len(packet)

    while idx < max_len:
        length = packet[idx]
        if length == 0:
            break
        if (length & 0xC0) != 0 or idx + 1 + length > max_len:
            return None
        label_bytes = packet[idx + 1 : idx + 1 + length]
        try:
            label = label_bytes.decode("ascii")
        except UnicodeDecodeError:
            return None
        labels.append(label)
        idx += 1 + length
        if len(labels) > 127:
            return None

    if not labels:
        return None
    domain = ".".join(labels).lower().rstrip(".")
    if (
        "." not in domain
        or domain.endswith(".arpa")
        or domain.endswith(".local")
        or domain == "localhost"
    ):
        return None
    return domain


def build_nxdomain_response(query_packet: bytes) -> bytes:
    """Build a minimal RFC 1035 NXDOMAIN response for a blocked DNS query."""
    if len(query_packet) < 12:
        return b""
    tx_id = query_packet[:2]
    # QR=1 (response), RD copied from query, RA=1, RCODE=3 (NXDOMAIN)
    rd = query_packet[2] & 0x01
    flags = bytes([0x80 | rd, 0x83])
    qdcount = query_packet[4:6]
    # ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    header = tx_id + flags + qdcount + b"\x00\x00\x00\x00\x00\x00"

    # Copy original question section cleanly (up to null byte + 4 bytes QTYPE/QCLASS)
    idx = 12
    while idx < len(query_packet) and query_packet[idx] != 0:
        idx += 1 + query_packet[idx]
    question_end = min(len(query_packet), idx + 5)
    return header + query_packet[12:question_end]


def normalize_domain_input(raw: str) -> str:
    """Extract a clean lowercase hostname from either a bare domain or a full URL."""
    s = raw.strip().lower()
    if "://" in s:
        parsed = urlparse(s)
        host = parsed.hostname or ""
    else:
        host = s.split("/", 1)[0].split(":", 1)[0]
    return host.strip().rstrip(".")


def _matches_domain_set(domain: str, domain_set: set[str] | frozenset[str]) -> bool:
    """Return True if domain or any parent suffix is in domain_set."""
    d = domain.strip().lower().rstrip(".")
    if not d:
        return False
    if d in domain_set:
        return True
    parts = d.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in domain_set:
            return True
    return False


class BlocklistManager:
    """Manages adblock toggle, custom blocked domains, and whitelist with live reload."""

    def __init__(self, path: Path = DEFAULT_BLOCKLIST_PATH) -> None:
        self.path = path
        self.adblock_enabled: bool = False
        self.custom_blocked: set[str] = set()
        self.whitelist: set[str] = set()
        self._last_mtime: float = -1.0
        self._lock = threading.Lock()
        self.load(force=True)

    def load(self, force: bool = False) -> None:
        if not self.path.is_file():
            if force:
                with self._lock:
                    self.adblock_enabled = False
                    self.custom_blocked = set()
                    self.whitelist = set()
            return
        try:
            mtime = self.path.stat().st_mtime
            if not force and mtime == self._last_mtime:
                return
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            with self._lock:
                self.adblock_enabled = bool(raw.get("adblock_enabled", False))
                self.custom_blocked = {
                    normalize_domain_input(str(d))
                    for d in (raw.get("custom_blocked") or [])
                    if normalize_domain_input(str(d))
                }
                self.whitelist = {
                    normalize_domain_input(str(d))
                    for d in (raw.get("whitelist") or [])
                    if normalize_domain_input(str(d))
                }
                self._last_mtime = mtime
        except Exception:
            pass

    def save(self) -> None:
        with self._lock:
            payload = json.dumps(
                {
                    "adblock_enabled": self.adblock_enabled,
                    "custom_blocked": sorted(self.custom_blocked),
                    "whitelist": sorted(self.whitelist),
                },
                indent=2,
            )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(payload, encoding="utf-8")
        os.chmod(self.path, 0o644)
        self._last_mtime = self.path.stat().st_mtime

    def set_adblock(self, enabled: bool) -> None:
        self.load()
        with self._lock:
            self.adblock_enabled = enabled
        self.save()

    def block_domain(self, domain: str) -> str:
        dom = normalize_domain_input(domain)
        if not dom:
            return ""
        self.load()
        with self._lock:
            self.custom_blocked.add(dom)
            self.whitelist.discard(dom)
        self.save()
        return dom

    def unblock_domain(self, domain: str) -> str:
        dom = normalize_domain_input(domain)
        if not dom:
            return ""
        self.load()
        with self._lock:
            self.custom_blocked.discard(dom)
            if _matches_domain_set(dom, BUILTIN_AD_DOMAINS):
                self.whitelist.add(dom)
        self.save()
        return dom

    def is_blocked(self, domain: str) -> bool:
        with self._lock:
            if _matches_domain_set(domain, self.whitelist):
                return False
            if _matches_domain_set(domain, self.custom_blocked):
                return True
            if self.adblock_enabled and _matches_domain_set(domain, BUILTIN_AD_DOMAINS):
                return True
        return False


class LanDomainHistoryStore:
    """Thread-safe persistent history of (client_ip, domain) visits."""

    def __init__(
        self, path: Path = DEFAULT_LAN_HISTORY_PATH, owner_user: str | None = None
    ) -> None:
        self.path = path
        self.owner_user = owner_user
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str], LanDomainVisit] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            self._records.clear()
            if not self.path.is_file():
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    for item in raw:
                        cip = str(item.get("client_ip") or "").strip()
                        dom = str(item.get("domain") or "").strip().lower()
                        if cip and dom:
                            self._records[(cip, dom)] = LanDomainVisit(
                                client_ip=cip,
                                domain=dom,
                                first_seen=str(item.get("first_seen") or ""),
                                last_seen=str(item.get("last_seen") or ""),
                                hits=int(item.get("hits") or 1),
                                blocked=bool(item.get("blocked", False)),
                            )
            except Exception:
                pass

    def record(
        self,
        client_ip: str,
        domain: str,
        blocked: bool = False,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        key = (client_ip.strip(), domain.strip().lower())
        with self._lock:
            existing = self._records.get(key)
            if existing:
                existing.last_seen = ts
                existing.hits += 1
                existing.blocked = blocked
            else:
                self._records[key] = LanDomainVisit(
                    client_ip=key[0],
                    domain=key[1],
                    first_seen=ts,
                    last_seen=ts,
                    hits=1,
                    blocked=blocked,
                )

    def save(self) -> None:
        with self._lock:
            entries = sorted(
                self._records.values(), key=lambda r: r.last_seen, reverse=True
            )[:MAX_LAN_ENTRIES]
            payload = json.dumps([asdict(e) for e in entries], indent=2)

        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.chmod(tmp, 0o644)
        if self.owner_user and os.geteuid() == 0:
            try:
                pw = pwd.getpwnam(self.owner_user)
                os.chown(tmp, pw.pw_uid, pw.pw_gid)
                os.chown(self.path.parent, pw.pw_uid, pw.pw_gid)
            except Exception:
                pass
        tmp.replace(self.path)

    def list_visits(
        self, client_ip: str = "", search: str = "", limit: int = 500
    ) -> list[LanDomainVisit]:
        q = search.strip().lower()
        cip = client_ip.strip()
        with self._lock:
            items = list(self._records.values())
        if cip:
            items = [v for v in items if v.client_ip == cip]
        if q:
            items = [v for v in items if q in v.domain or q in v.client_ip]
        items.sort(key=lambda r: r.last_seen, reverse=True)
        return items[:limit]

    def clear(self) -> None:
        with self._lock:
            self._records.clear()
        self.save()


def forward_dns_query(packet: bytes, timeout: float = 2.0) -> bytes | None:
    """Forward a raw DNS query to upstream DNS servers and return raw response."""
    for upstream in UPSTREAM_SERVERS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(packet, upstream)
            resp, _ = sock.recvfrom(4096)
            return resp
        except OSError:
            continue
        finally:
            sock.close()
    return None


def serve_lan_dns(
    bind_ip: str,
    pid_file: Path,
    history_file: Path,
    owner_user: str | None = None,
    port: int = 53,
) -> int:
    """Run the UDP DNS forwarding logger & blocker until SIGTERM/SIGINT."""
    store = LanDomainHistoryStore(path=history_file, owner_user=owner_user)
    if owner_user:
        try:
            blocklist_path = Path(pwd.getpwnam(owner_user).pw_dir) / ".config" / "pokonet" / "blocklist.json"
        except KeyError:
            blocklist_path = DEFAULT_BLOCKLIST_PATH
    else:
        blocklist_path = DEFAULT_BLOCKLIST_PATH
    blocker = BlocklistManager(path=blocklist_path)
    stop_event = threading.Event()

    def _handle_sig(_signum, _frame) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, port))
    sock.settimeout(1.0)

    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")
    os.chmod(pid_file, 0o644)

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=32)

    def _handle_packet(data: bytes, client_addr: tuple[str, int]) -> None:
        client_ip = client_addr[0]
        domain = parse_dns_question_domain(data)
        if domain and blocker.is_blocked(domain):
            store.record(client_ip, domain, blocked=True)
            nx = build_nxdomain_response(data)
            if nx:
                try:
                    sock.sendto(nx, client_addr)
                except OSError:
                    pass
            return

        if domain:
            store.record(client_ip, domain, blocked=False)
        resp = forward_dns_query(data)
        if resp:
            try:
                sock.sendto(resp, client_addr)
            except OSError:
                pass

    last_flush = time.monotonic()
    try:
        while not stop_event.is_set():
            try:
                data, client_addr = sock.recvfrom(4096)
                pool.submit(_handle_packet, data, client_addr)
            except socket.timeout:
                pass
            except OSError:
                if stop_event.is_set():
                    break
            now = time.monotonic()
            if now - last_flush >= 2.5:
                blocker.load()
                store.save()
                last_flush = now
    finally:
        store.save()
        pool.shutdown(wait=False)
        sock.close()
        try:
            if pid_file.exists():
                pid_file.unlink()
        except OSError:
            pass
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        sys.stderr.write("Usage: lan_dns.py <bind_ip> <pid_file> <history_file> [owner_user]\n")
        return 2
    bind_ip = argv[1]
    pid_file = Path(argv[2])
    history_file = Path(argv[3])
    owner_user = argv[4] if len(argv) >= 5 else None
    return serve_lan_dns(bind_ip, pid_file, history_file, owner_user=owner_user)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
