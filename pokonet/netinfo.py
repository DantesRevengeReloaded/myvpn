"""Local network diagnostics, live latency/throughput, DNS, and LAN device scanner."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import re
import socket
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .mac_vendor import lookup_mac_vendor


@dataclass
class PingStats:
    """Latency and packet loss metrics for a ping target."""

    target: str
    reachable: bool
    avg_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    jitter_ms: float | None = None
    packet_loss_pct: float = 100.0

    def format_short(self) -> str:
        if not self.reachable or self.avg_ms is None:
            return "Unreachable (100% loss)"
        jitter = f" ±{self.jitter_ms:.1f} ms" if self.jitter_ms is not None else ""
        loss = f", {self.packet_loss_pct:.0f}% loss" if self.packet_loss_pct > 0 else ""
        return f"{self.avg_ms:.1f} ms{jitter}{loss}"


@dataclass
class LanDevice:
    """A device discovered on the local network."""

    ip: str
    mac: str
    interface: str
    state: str
    hostname: str = ""
    role: str = ""
    vendor: str = ""


@dataclass
class NetworkOverview:
    """Comprehensive snapshot of the host's network and VPN state."""

    interface: str = "Unknown"
    local_ip: str = "Unknown"
    subnet: str = ""
    gateway: str = "Unknown"
    mac_address: str = ""
    wifi_ssid: str = ""
    wifi_signal: str = ""
    vpn_interface: str = ""
    vpn_ip: str = ""
    dns_servers: list[str] = field(default_factory=list)
    vpn_dns_active: bool = False
    internet_ping: PingStats | None = None
    gateway_ping: PingStats | None = None
    lan_device_count: int = 0


def _run_cmd(cmd: list[str], timeout: float = 5.0) -> str:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.stdout or ""
    except Exception:
        return ""


def parse_ping_output(target: str, output: str) -> PingStats:
    """Parse Linux iputils `ping` stdout into PingStats."""
    loss_match = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", output)
    loss_pct = float(loss_match.group(1)) if loss_match else 100.0

    rtt_match = re.search(
        r"rtt min/avg/max/mdev\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms",
        output,
    )
    if not rtt_match:
        return PingStats(target=target, reachable=False, packet_loss_pct=loss_pct)

    return PingStats(
        target=target,
        reachable=True,
        min_ms=float(rtt_match.group(1)),
        avg_ms=float(rtt_match.group(2)),
        max_ms=float(rtt_match.group(3)),
        jitter_ms=float(rtt_match.group(4)),
        packet_loss_pct=loss_pct,
    )


def measure_ping(target: str = "1.1.1.1", count: int = 3, timeout: float = 4.0) -> PingStats:
    """Measure ping latency, jitter, and packet loss to a target host."""
    if not target or target == "Unknown":
        return PingStats(target=target or "", reachable=False)
    output = _run_cmd(
        ["ping", "-c", str(count), "-i", "0.2", "-W", "1", target],
        timeout=timeout,
    )
    return parse_ping_output(target, output)


def get_default_route() -> tuple[str, str, str]:
    """Return (interface, gateway, prefsrc_ip) for the primary default route."""
    raw = _run_cmd(["ip", "-j", "route", "show", "default"])
    try:
        routes = json.loads(raw) if raw.strip() else []
    except json.JSONDecodeError:
        routes = []

    # Prefer physical/non-tun default route when present, else first route
    chosen = None
    for r in routes:
        dev = str(r.get("dev") or "")
        if dev and not dev.startswith(("tun", "wg", "tap")):
            chosen = r
            break
    if chosen is None and routes:
        chosen = routes[0]

    if not chosen:
        return "Unknown", "Unknown", "Unknown"

    return (
        str(chosen.get("dev") or "Unknown"),
        str(chosen.get("gateway") or "Unknown"),
        str(chosen.get("prefsrc") or "Unknown"),
    )


def get_interface_details(
    primary_dev: str,
) -> tuple[str, str, str, str, str]:
    """Return (local_ip, subnet_cidr, mac, vpn_dev, vpn_ip)."""
    raw = _run_cmd(["ip", "-j", "addr"])
    try:
        ifaces = json.loads(raw) if raw.strip() else []
    except json.JSONDecodeError:
        return "Unknown", "", "", "", ""

    local_ip = "Unknown"
    subnet = ""
    mac = ""
    vpn_dev = ""
    vpn_ip = ""

    for iface in ifaces:
        name = str(iface.get("ifname") or "")
        addr_info = iface.get("addr_info") or []

        if name == primary_dev:
            mac = str(iface.get("address") or "")
            for info in addr_info:
                if info.get("family") == "inet":
                    ip = str(info.get("local") or "")
                    prefix = info.get("prefixlen")
                    if ip:
                        local_ip = ip
                        if prefix is not None:
                            try:
                                net = ipaddress.ip_network(
                                    f"{ip}/{prefix}", strict=False
                                )
                                subnet = str(net)
                            except ValueError:
                                subnet = f"{ip}/{prefix}"
                        break

        if name.startswith(("tun", "wg", "tap")):
            for info in addr_info:
                if info.get("family") == "inet":
                    vpn_dev = name
                    vpn_ip = str(info.get("local") or "")
                    break

    return local_ip, subnet, mac, vpn_dev, vpn_ip


def get_wifi_info(interface: str) -> tuple[str, str]:
    """Return (ssid, signal_pct) if interface is an active Wi-Fi connection."""
    raw = _run_cmd(
        ["nmcli", "-t", "-f", "IN-USE,SSID,SIGNAL,DEVICE", "dev", "wifi", "list"],
        timeout=4.0,
    )
    for line in raw.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] == "*" and (not interface or parts[3] == interface):
            ssid = parts[1] or "(Hidden)"
            signal = f"{parts[2]}%" if parts[2] else ""
            return ssid, signal
    return "", ""


def get_dns_info(vpn_interface: str = "") -> tuple[list[str], bool]:
    """Return (dns_servers, vpn_dns_active) from resolvectl."""
    raw = _run_cmd(["resolvectl", "dns"], timeout=3.0)
    servers: list[str] = []
    vpn_dns_active = False

    for line in raw.splitlines():
        if ":" not in line:
            continue
        left, right = line.split(":", 1)
        ips = [tok.strip() for tok in right.strip().split() if tok.strip()]
        if not ips:
            continue
        if vpn_interface and f"({vpn_interface})" in left:
            vpn_dns_active = True
            for ip in ips:
                if ip not in servers:
                    servers.insert(0, ip)
        else:
            for ip in ips:
                if ip not in servers:
                    servers.append(ip)

    return servers, vpn_dns_active


def read_interface_bytes(interface: str) -> tuple[int, int]:
    """Read cumulative (rx_bytes, tx_bytes) for an interface from /proc/net/dev."""
    proc_path = Path("/proc/net/dev")
    if not proc_path.is_file() or not interface or interface == "Unknown":
        return 0, 0
    try:
        for line in proc_path.read_text(encoding="utf-8").splitlines()[2:]:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            if name.strip() == interface:
                cols = rest.split()
                if len(cols) >= 9:
                    return int(cols[0]), int(cols[8])
    except Exception:
        pass
    return 0, 0


def format_bytes(num_bytes: float) -> str:
    """Format byte count into human-readable string."""
    units = ("B", "KB", "MB", "GB", "TB")
    val = max(0.0, float(num_bytes))
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def _resolve_hostname(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


def _ping_sweep_subnet(subnet_cidr: str, max_hosts: int = 254) -> None:
    """Gently ping hosts in a local /24 subnet to populate the OS ARP table."""
    try:
        net = ipaddress.ip_network(subnet_cidr, strict=False)
    except ValueError:
        return

    hosts = [str(h) for h in net.hosts()][:max_hosts]
    if not hosts:
        return

    def _ping_one(host_ip: str) -> None:
        subprocess.run(
            ["ping", "-c", "1", "-W", "1", host_ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
        list(pool.map(_ping_one, hosts))


def parse_ip_neigh(
    raw_json: str,
    primary_dev: str = "",
    gateway: str = "",
    local_ip: str = "",
    local_mac: str = "",
    include_virtual: bool = False,
) -> list[LanDevice]:
    """Parse `ip -j neigh` output into LanDevice entries."""
    try:
        entries = json.loads(raw_json) if raw_json.strip() else []
    except json.JSONDecodeError:
        entries = []

    devices: list[LanDevice] = []
    seen_ips: set[str] = set()

    # Always include this host first
    if local_ip and local_ip != "Unknown":
        devices.append(
            LanDevice(
                ip=local_ip,
                mac=local_mac or "-",
                interface=primary_dev or "-",
                state="THIS PC",
                hostname=socket.gethostname(),
                role="This PC",
                vendor=lookup_mac_vendor(local_mac) if local_mac else "Unknown",
            )
        )
        seen_ips.add(local_ip)

    for entry in entries:
        ip = str(entry.get("dst") or "").strip()
        dev = str(entry.get("dev") or "").strip()
        mac = str(entry.get("lladdr") or "").strip()
        states = entry.get("state") or []
        state = ",".join(str(s) for s in states) if isinstance(states, list) else str(states)

        if not ip or ip in seen_ips:
            continue
        # Skip IPv6 link-local / multicast noise and FAILED entries
        if ":" in ip or "FAILED" in state or "INCOMPLETE" in state:
            continue
        if not include_virtual:
            if primary_dev and dev != primary_dev:
                continue
            if dev.startswith(("docker", "br-", "veth", "virbr")):
                continue

        role = "Router / Gateway" if ip == gateway else "Device"
        devices.append(
            LanDevice(
                ip=ip,
                mac=mac or "-",
                interface=dev,
                state=state or "KNOWN",
                role=role,
                vendor=lookup_mac_vendor(mac) if mac else "Unknown",
            )
        )
        seen_ips.add(ip)

    return devices


def scan_lan_devices(
    active_sweep: bool = False,
    include_virtual: bool = False,
    resolve_names: bool = True,
) -> tuple[list[LanDevice], str, str]:
    """Discover devices on the local network.

    Returns (devices, interface, subnet_cidr).
    """
    primary_dev, gateway, pref_ip = get_default_route()
    local_ip, subnet, mac, _vpn_dev, _vpn_ip = get_interface_details(primary_dev)
    if local_ip == "Unknown" and pref_ip != "Unknown":
        local_ip = pref_ip

    if active_sweep and subnet:
        _ping_sweep_subnet(subnet)

    raw_neigh = _run_cmd(["ip", "-j", "neigh"], timeout=4.0)
    devices = parse_ip_neigh(
        raw_neigh,
        primary_dev=primary_dev,
        gateway=gateway,
        local_ip=local_ip,
        local_mac=mac,
        include_virtual=include_virtual,
    )

    if resolve_names and len(devices) > 1:
        def _fill_name(dev: LanDevice) -> None:
            if not dev.hostname:
                dev.hostname = _resolve_hostname(dev.ip)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(_fill_name, devices))

    # Sort: This PC, Router/Gateway, then by IP address
    def _sort_key(d: LanDevice) -> tuple[int, tuple[int, ...]]:
        rank = 0 if d.role == "This PC" else (1 if d.role == "Router / Gateway" else 2)
        try:
            octets = tuple(int(x) for x in d.ip.split("."))
        except ValueError:
            octets = (999,)
        return (rank, octets)

    devices.sort(key=_sort_key)
    return devices, primary_dev, subnet


def get_network_overview(include_ping: bool = True) -> NetworkOverview:
    """Collect a full network overview snapshot."""
    primary_dev, gateway, pref_ip = get_default_route()
    local_ip, subnet, mac, vpn_dev, vpn_ip = get_interface_details(primary_dev)
    if local_ip == "Unknown" and pref_ip != "Unknown":
        local_ip = pref_ip

    ssid, signal = get_wifi_info(primary_dev)
    dns_servers, vpn_dns_active = get_dns_info(vpn_interface=vpn_dev)

    raw_neigh = _run_cmd(["ip", "-j", "neigh"], timeout=3.0)
    devices = parse_ip_neigh(
        raw_neigh,
        primary_dev=primary_dev,
        gateway=gateway,
        local_ip=local_ip,
        local_mac=mac,
        include_virtual=False,
    )

    inet_ping = None
    gw_ping = None
    if include_ping:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_inet = pool.submit(measure_ping, "1.1.1.1", 3)
            f_gw = pool.submit(measure_ping, gateway, 3)
            inet_ping = f_inet.result()
            gw_ping = f_gw.result()

    return NetworkOverview(
        interface=primary_dev,
        local_ip=local_ip,
        subnet=subnet,
        gateway=gateway,
        mac_address=mac,
        wifi_ssid=ssid,
        wifi_signal=signal,
        vpn_interface=vpn_dev,
        vpn_ip=vpn_ip,
        dns_servers=dns_servers,
        vpn_dns_active=vpn_dns_active,
        internet_ping=inet_ping,
        gateway_ping=gw_ping,
        lan_device_count=len(devices),
    )


@dataclass
class LeakAuditResult:
    """Result of an IPv4 + IPv6 + DNS leak audit."""

    ipv4_ip: str
    ipv4_country: str
    ipv6_leaked: bool
    ipv6_ip: str
    dns_servers: list[str]
    vpn_dns_active: bool
    vpn_connected: bool
    ipv6_disabled_in_kernel: bool


def is_ipv6_disabled_in_kernel() -> bool:
    """Return True if net.ipv6.conf.all.disable_ipv6 == 1."""
    p = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6")
    try:
        return p.read_text(encoding="utf-8").strip() == "1"
    except OSError:
        return False


def check_public_ipv6(timeout: float = 3.0) -> str | None:
    """Attempt to reach an IPv6-only endpoint. Returns exposed IPv6 or None."""
    try:
        req = urllib.request.Request(
            "https://api6.ipify.org?format=json",
            headers={"User-Agent": "pokonet/0.1"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        ip = str(data.get("ip") or "").strip()
        return ip if ":" in ip else None
    except Exception:
        return None


def run_leak_audit(vpn_connected: bool = False) -> LeakAuditResult:
    """Run a live IPv4 + IPv6 + DNS leak audit."""
    from .ip_check import get_public_ip_info

    primary_dev, _gw, _pref = get_default_route()
    _lip, _sub, _mac, vpn_dev, _vip = get_interface_details(primary_dev)
    dns_servers, vpn_dns_active = get_dns_info(vpn_interface=vpn_dev)
    ipv6_disabled = is_ipv6_disabled_in_kernel()

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_v4 = pool.submit(get_public_ip_info, 5)
        f_v6 = pool.submit(check_public_ipv6, 3.0)
        v4_info = f_v4.result()
        v6_ip = f_v6.result()

    return LeakAuditResult(
        ipv4_ip=v4_info.ip if v4_info else "Unavailable",
        ipv4_country=v4_info.format_one_line() if v4_info else "Unavailable",
        ipv6_leaked=bool(v6_ip),
        ipv6_ip=v6_ip or "",
        dns_servers=dns_servers,
        vpn_dns_active=vpn_dns_active,
        vpn_connected=vpn_connected or bool(vpn_dev),
        ipv6_disabled_in_kernel=ipv6_disabled,
    )


@dataclass
class SpeedtestResult:
    """Result of an internet download/upload/ping speed test."""

    download_mbps: float
    upload_mbps: float
    ping: PingStats
    error: str = ""


def calc_mbps(num_bytes: int, elapsed_seconds: float) -> float:
    """Convert bytes transferred over elapsed seconds to Mbps."""
    if num_bytes <= 0 or elapsed_seconds <= 0:
        return 0.0
    return (num_bytes * 8.0) / (elapsed_seconds * 1_000_000.0)


def run_speedtest(
    on_progress: Callable[[str], None] | None = None,
    max_phase_seconds: float = 6.0,
) -> SpeedtestResult:
    """Run a lightweight Download, Upload, and Ping test via Cloudflare."""
    progress = on_progress or (lambda _m: None)
    progress("Measuring ping & jitter (1.1.1.1)...")
    ping = measure_ping("1.1.1.1", count=4)

    dl_mbps = 0.0
    ul_mbps = 0.0
    err = ""

    # Download test (up to 10 MB or max_phase_seconds)
    progress("Testing download speed...")
    try:
        req = urllib.request.Request(
            "https://speed.cloudflare.com/__down?bytes=10000000",
            headers={"User-Agent": "pokonet/0.1"},
        )
        t0 = time.monotonic()
        total_dl = 0
        with urllib.request.urlopen(req, timeout=10) as resp:
            while True:
                chunk = resp.read(128 * 1024)
                if not chunk:
                    break
                total_dl += len(chunk)
                if time.monotonic() - t0 >= max_phase_seconds:
                    break
        dl_mbps = calc_mbps(total_dl, time.monotonic() - t0)
    except Exception as exc:
        err = f"Download test failed: {exc}"

    # Upload test (2 MB payload)
    progress(f"Download: {dl_mbps:.2f} Mbps — Testing upload speed...")
    try:
        payload = b"\x00" * (2 * 1024 * 1024)
        req = urllib.request.Request(
            "https://speed.cloudflare.com/__up",
            data=payload,
            method="POST",
            headers={
                "User-Agent": "pokonet/0.1",
                "Content-Type": "application/octet-stream",
            },
        )
        t0 = time.monotonic()
        with urllib.request.urlopen(req, timeout=12) as resp:
            resp.read(64)
        ul_mbps = calc_mbps(len(payload), time.monotonic() - t0)
    except Exception as exc:
        if not err:
            err = f"Upload test failed: {exc}"

    return SpeedtestResult(
        download_mbps=round(dl_mbps, 2),
        upload_mbps=round(ul_mbps, 2),
        ping=ping,
        error=err,
    )


@dataclass
class ListeningPort:
    """A listening TCP/UDP socket on this PC."""

    protocol: str
    port: str
    bind_address: str
    exposure: str  # "Local Only (Safe)" | "Exposed to LAN"
    process: str


@dataclass
class WifiNetwork:
    """A nearby Wi-Fi network discovered via nmcli."""

    in_use: bool
    ssid: str
    channel: str
    band: str
    rate: str
    signal: int
    security: str


_SS_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def parse_listening_ports(raw: str) -> list[ListeningPort]:
    """Parse `ss -tulnp` output into deduplicated ListeningPort entries."""
    ports: list[ListeningPort] = []
    seen: set[tuple[str, str, str]] = set()

    for line in raw.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].upper()
        local_ep = parts[4]
        proc_col = " ".join(parts[6:]) if len(parts) > 6 else ""

        if local_ep.startswith("[") and "]:" in local_ep:
            addr, port = local_ep[1:].rsplit("]:", 1)
        elif ":" in local_ep:
            addr, port = local_ep.rsplit(":", 1)
        else:
            continue

        # Strip %iface suffix (e.g. 127.0.0.53%lo)
        clean_addr = addr.split("%", 1)[0]
        key = (proto, port, clean_addr)
        if key in seen:
            continue
        seen.add(key)

        is_local = (
            clean_addr.startswith("127.")
            or clean_addr == "::1"
        )
        exposure = "Local Only (Safe)" if is_local else "Exposed to LAN"

        proc_name = "system"
        m = _SS_PROC_RE.search(proc_col)
        if m:
            proc_name = f"{m.group(1)} (PID {m.group(2)})"

        ports.append(
            ListeningPort(
                protocol=proto,
                port=port,
                bind_address=clean_addr,
                exposure=exposure,
                process=proc_name,
            )
        )

    # Sort exposed ports first, then by port number
    def _sort_key(p: ListeningPort) -> tuple[int, int, str]:
        exp_rank = 0 if p.exposure == "Exposed to LAN" else 1
        pnum = int(p.port) if p.port.isdigit() else 99999
        return (exp_rank, pnum, p.protocol)

    ports.sort(key=_sort_key)
    return ports


def get_listening_ports() -> list[ListeningPort]:
    """List listening TCP/UDP ports on this PC."""
    raw = _run_cmd(["ss", "-tulnp"], timeout=4.0)
    return parse_listening_ports(raw)


def parse_wifi_scan(raw: str) -> list[WifiNetwork]:
    """Parse `nmcli -t -f IN-USE,SSID,CHAN,FREQ,RATE,SIGNAL,SECURITY dev wifi list`."""
    networks: list[WifiNetwork] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        in_use = parts[0].strip() == "*"
        ssid = parts[1].strip() or "(Hidden)"
        chan = parts[2].strip()
        freq = parts[3].strip()
        rate = parts[4].strip()
        sig_str = parts[5].strip()
        sec = ":".join(parts[6:]).strip() or "Open"

        band = "5 GHz" if freq.startswith("5") else ("6 GHz" if freq.startswith("6") else "2.4 GHz")
        sig = int(sig_str) if sig_str.isdigit() else 0

        networks.append(
            WifiNetwork(
                in_use=in_use,
                ssid=ssid,
                channel=chan,
                band=band,
                rate=rate,
                signal=sig,
                security=sec,
            )
        )

    networks.sort(key=lambda w: (not w.in_use, -w.signal))
    return networks


def scan_wifi_channels() -> list[WifiNetwork]:
    """Scan nearby Wi-Fi networks, channels, bands, and signal strength."""
    raw = _run_cmd(
        ["nmcli", "-t", "-f", "IN-USE,SSID,CHAN,FREQ,RATE,SIGNAL,SECURITY", "dev", "wifi", "list"],
        timeout=8.0,
    )
    return parse_wifi_scan(raw)



