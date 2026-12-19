"""Command-line interface and interactive terminal menu for pokonet."""

from __future__ import annotations

import argparse
import sys
import time

from . import __version__
from .activity import DeviceWatchlist, DomainHistoryStore, get_active_app_connections
from .ip_check import get_public_ip_info
from .lan_dns import BlocklistManager, LanDomainHistoryStore
from .manager import VpnManager
from .netinfo import (
    get_listening_ports,
    get_network_overview,
    run_leak_audit,
    run_speedtest,
    scan_lan_devices,
    scan_wifi_channels,
)
from .tor_browser import find_tor_browser, install_tor_browser, launch_tor_browser


def _print_ip(label: str) -> None:
    info = get_public_ip_info()
    if info:
        print(f"{label}: {info.format_one_line()}")
    else:
        print(f"{label}: (unable to reach IP check service)")


def _cmd_countries(manager: VpnManager, source: str, refresh: bool) -> int:
    try:
        countries = manager.list_countries(source=source, force_refresh=refresh)
    except Exception as exc:
        print(f"Error fetching servers: {exc}", file=sys.stderr)
        return 1

    if not countries:
        print("No servers available. Try --refresh or add .ovpn files to configs/.")
        return 0

    print(f"{'#':>3}  {'Code':<4}  {'Country':<26}  {'Servers':>7}  {'Top Speed':>11}  {'Best Ping':>9}  Sources")
    print("-" * 82)
    for idx, c in enumerate(countries, start=1):
        speed = f"{c.top_speed_mbps:.1f} Mbps" if c.top_speed_mbps > 0 else "N/A"
        ping = f"{c.best_ping_ms} ms" if c.best_ping_ms is not None else "N/A"
        srcs = ",".join(c.sources)
        print(
            f"{idx:>3}  {c.country_code:<4}  {c.country_name[:26]:<26}  "
            f"{c.server_count:>7}  {speed:>11}  {ping:>9}  {srcs}"
        )
    return 0


def _cmd_servers(
    manager: VpnManager, country: str, source: str, refresh: bool, limit: int
) -> int:
    try:
        servers = manager.filter_servers_by_country(
            country, source=source, force_refresh=refresh
        )
    except Exception as exc:
        print(f"Error fetching servers: {exc}", file=sys.stderr)
        return 1

    if not servers:
        print(f"No servers found for '{country}'.")
        return 1

    print(f"{'Idx':>3}  {'Source':<8}  {'Hostname':<24}  {'IP':<16}  {'Speed':>11}  {'Ping':>7}")
    print("-" * 80)
    for idx, s in enumerate(servers[:limit]):
        speed = f"{s.speed_mbps:.1f} Mbps" if s.speed_bps else "N/A"
        ping = f"{s.ping_ms} ms" if s.ping_ms is not None else "N/A"
        print(
            f"{idx:>3}  {s.source:<8}  {s.hostname[:24]:<24}  "
            f"{s.ip[:16]:<16}  {speed:>11}  {ping:>7}"
        )
    return 0


def _cmd_connect(
    manager: VpnManager,
    country: str,
    source: str,
    server_index: int | None,
    retries: int,
    refresh: bool,
    verbose: bool,
    block_ipv6: bool = True,
    enable_killswitch: bool = False,
) -> int:
    _print_ip("Current IP (before)")

    def on_log(line: str) -> None:
        if verbose or line.startswith(
            ("Attempt ", "Starting ", "Server ", "Disconnecting ", "IPv6 ", "Kill Switch")
        ):
            print(f"  {line}")

    ok, msg, _server = manager.connect_country(
        country_query=country,
        source=source,
        use_pkexec=False,
        max_retries=retries,
        server_index=server_index,
        force_refresh=refresh,
        block_ipv6=block_ipv6,
        enable_killswitch=enable_killswitch,
        on_log=on_log,
    )
    print(msg)
    if not ok:
        return 1

    time.sleep(1.0)
    _print_ip("New IP (after)     ")
    return 0


def _cmd_disconnect(manager: VpnManager) -> int:
    ok, msg = manager.disconnect(use_pkexec=False, on_log=lambda m: print(f"  {m}"))
    print(msg)
    if ok:
        time.sleep(1.0)
        _print_ip("Restored IP")
        return 0
    return 1


def _cmd_status(manager: VpnManager, include_ip: bool) -> int:
    state, ip_info = manager.get_status(include_ip=include_ip)
    net = get_network_overview(include_ping=include_ip)

    if state.connected and state.server:
        srv = state.server
        print(
            f"VPN Status  : CONNECTED (PID {state.pid})\n"
            f"VPN Server  : [{srv.get('country_code')}] {srv.get('hostname')} "
            f"({srv.get('ip')}) [{srv.get('source')}]"
        )
    else:
        print("VPN Status  : DISCONNECTED")

    if include_ip:
        if ip_info:
            print(f"Public IP   : {ip_info.format_one_line()}")
        else:
            print("Public IP   : (unable to reach IP check service)")

    iface_str = f"{net.interface} ({net.local_ip})"
    if net.wifi_ssid:
        iface_str += f" — Wi-Fi: {net.wifi_ssid} ({net.wifi_signal})"
    print(f"Interface   : {iface_str}")
    print(f"Gateway     : {net.gateway}" + (f"  |  Subnet: {net.subnet}" if net.subnet else ""))
    if net.vpn_interface:
        print(f"VPN Tunnel  : {net.vpn_interface} ({net.vpn_ip})")
    dns_str = ", ".join(net.dns_servers[:4]) if net.dns_servers else "System default"
    dns_note = " (via VPN)" if net.vpn_dns_active else ""
    print(f"DNS Servers : {dns_str}{dns_note}")
    if net.internet_ping:
        print(f"Internet    : Ping {net.internet_ping.format_short()} (1.1.1.1)")
    if net.gateway_ping:
        print(f"Router Ping : {net.gateway_ping.format_short()} ({net.gateway})")
    print(f"LAN Devices : {net.lan_device_count} visible (run 'pokonet devices --scan' for full scan)")
    return 0


def _cmd_netinfo(no_ping: bool) -> int:
    net = get_network_overview(include_ping=not no_ping)
    ip_info = get_public_ip_info()
    print("=== Network Control Panel Overview ===")
    if ip_info:
        print(f"Public IP   : {ip_info.format_one_line()}")
    print(f"Interface   : {net.interface} (MAC {net.mac_address or 'N/A'})")
    if net.wifi_ssid:
        print(f"Wi-Fi       : {net.wifi_ssid} (Signal {net.wifi_signal})")
    print(f"Local IP    : {net.local_ip}  |  Subnet: {net.subnet or 'N/A'}")
    print(f"Gateway     : {net.gateway}")
    if net.vpn_interface:
        print(f"VPN Tunnel  : {net.vpn_interface} ({net.vpn_ip})")
    else:
        print("VPN Tunnel  : Inactive")
    dns_str = ", ".join(net.dns_servers) if net.dns_servers else "None detected"
    print(f"DNS Servers : {dns_str}" + (" [VPN DNS Active]" if net.vpn_dns_active else ""))
    if net.internet_ping:
        p = net.internet_ping
        if p.reachable and p.min_ms is not None and p.max_ms is not None:
            print(
                f"Internet    : {p.format_short()} "
                f"(min {p.min_ms:.1f} / avg {p.avg_ms:.1f} / max {p.max_ms:.1f} ms)"
            )
        else:
            print(f"Internet    : {p.format_short()}")
    if net.gateway_ping:
        print(f"Router Ping : {net.gateway_ping.format_short()}")
    print(f"LAN Devices : {net.lan_device_count} currently in ARP cache")
    return 0


def _cmd_leaktest(manager: VpnManager) -> int:
    state = manager.load_state()
    audit = run_leak_audit(vpn_connected=state.connected)
    ks_active = manager.is_killswitch_active()

    print("=== PokoNet Privacy & Leak Audit ===")
    print(f"VPN Tunnel  : {'CONNECTED' if audit.vpn_connected else 'DISCONNECTED'}")
    print(f"Public IPv4 : {audit.ipv4_country}")
    if audit.ipv6_leaked and audit.vpn_connected:
        print(f"IPv6 Check  : [LEAK DETECTED] Public IPv6 exposed: {audit.ipv6_ip}")
    elif audit.ipv6_leaked:
        print(f"IPv6 Check  : [INFO] VPN disconnected (Normal IPv6 active: {audit.ipv6_ip})")
    else:
        note = " (blocked in kernel)" if audit.ipv6_disabled_in_kernel else ""
        print(f"IPv6 Check  : [PASS] No IPv6 leak detected{note}")
    dns_str = ", ".join(audit.dns_servers) if audit.dns_servers else "None"
    if audit.vpn_connected and audit.vpn_dns_active:
        print(f"DNS Check   : [PASS] DNS routed via VPN ({dns_str})")
    elif audit.vpn_connected:
        print(f"DNS Check   : [WARN] VPN active but non-VPN DNS detected ({dns_str})")
    else:
        print(f"DNS Check   : [INFO] VPN disconnected ({dns_str})")
    print(f"Kill Switch : {'ACTIVE (nftables)' if ks_active else 'INACTIVE'}")
    return 0


def _cmd_killswitch(manager: VpnManager, action: str) -> int:
    if action == "status":
        print("Kill Switch:", "ACTIVE" if manager.is_killswitch_active() else "INACTIVE")
        return 0
    if action == "on":
        state = manager.load_state()
        vpn_ip = state.server.get("ip") if (state.connected and state.server) else None
        ok, msg = manager.set_killswitch(True, vpn_ip=vpn_ip)
        print(msg)
        return 0 if ok else 1
    ok, msg = manager.set_killswitch(False)
    print(msg)
    return 0 if ok else 1


def _cmd_import(
    manager: VpnManager, files: list[str], username: str | None, password: str | None
) -> int:
    count, dest = manager.import_ovpn_files(files, username=username, password=password)
    print(f"Imported {count} .ovpn config(s) into {dest}")
    if username and password:
        print(f"Saved OpenVPN credentials to {dest / 'auth.txt'} (mode 0600)")
    return 0 if count > 0 else 1


def _cmd_devices(
    active_sweep: bool,
    include_virtual: bool,
    trust_mac: str | None = None,
    trust_name: str | None = None,
) -> int:
    watchlist = DeviceWatchlist()
    if trust_mac:
        dev = watchlist.set_trusted(trust_mac, trusted=True, nickname=trust_name)
        print(f"Marked {dev.mac} as TRUSTED" + (f" ({dev.nickname})" if dev.nickname else ""))
        return 0

    if active_sweep:
        print("Scanning local subnet for active devices (this takes ~2-3 seconds)...")
    devices, iface, subnet = scan_lan_devices(
        active_sweep=active_sweep,
        include_virtual=include_virtual,
        resolve_names=True,
    )
    unknowns = 0
    rows = []
    for d in devices:
        auto_trust = d.role == "This PC"
        known = watchlist.observe(
            d.mac, ip=d.ip, auto_trust=auto_trust, default_name=d.role if auto_trust else ""
        )
        trusted = bool(known and known.trusted)
        if not trusted:
            unknowns += 1
        trust_str = "TRUSTED" if trusted else "UNKNOWN!"
        nick = known.nickname if (known and known.nickname) else d.role
        rows.append((trust_str, d, nick))
    watchlist.save()

    alert = f"  [ALERT: {unknowns} UNKNOWN DEVICE(S)!]" if unknowns else "  [All trusted]"
    print(f"Found {len(devices)} device(s) on {iface} ({subnet or 'local network'}){alert}\n")
    print(
        f"{'Trust':<9}  {'IP Address':<15}  {'Nickname / Role':<16}  "
        f"{'Brand / Vendor':<24}  {'MAC Address':<18}  State"
    )
    print("-" * 108)
    for trust_str, d, nick in rows:
        print(
            f"{trust_str:<9}  {d.ip:<15}  {nick[:16]:<16}  "
            f"{(d.vendor or 'Unknown')[:24]:<24}  {d.mac:<18}  {d.state[:12]}"
        )
    return 0


def _cmd_history(search: str, limit: int, clear: bool, device_ip: str = "") -> int:
    pc_store = DomainHistoryStore()
    lan_store = LanDomainHistoryStore()
    if clear:
        pc_store.clear()
        lan_store.clear()
        print("Cleared saved domain history (This PC + All LAN Devices).")
        return 0

    lan_visits = lan_store.list_visits(client_ip=device_ip, search=search, limit=limit)
    pc_visits = [] if device_ip else pc_store.list_visits(search=search, limit=limit)

    if not lan_visits and not pc_visits:
        print("No domain history recorded yet. Start LAN DNS Logger or Live Site Tracking.")
        return 0

    print(f"{'Device':<16}  {'Website / Domain':<38}  {'Hits':>5}  Last Seen")
    print("-" * 82)
    for v in lan_visits:
        print(f"{v.client_ip:<16}  {v.domain[:38]:<38}  {v.hits:>5}  {v.last_seen}")
    for v in pc_visits:
        print(f"{'This PC':<16}  {v.domain[:38]:<38}  {v.hits:>5}  {v.last_seen}")
    return 0


def _cmd_landns(manager: VpnManager, action: str) -> int:
    if action == "status":
        print("LAN DNS Logger:", "ACTIVE" if manager.is_lan_dns_active() else "INACTIVE")
        return 0
    if action == "start":
        ok, msg, _ip = manager.start_lan_dns()
        print(msg)
        return 0 if ok else 1
    ok, msg = manager.stop_lan_dns()
    print(msg)
    return 0 if ok else 1


def _cmd_tor(manager: VpnManager, action: str, vpn_country: str | None = None) -> int:
    if action == "status":
        exe, label = find_tor_browser()
        if exe:
            print(f"Tor Browser : INSTALLED ({label}) -> {exe}")
        else:
            print("Tor Browser : NOT INSTALLED (run 'pokonet tor install')")
        return 0
    if action == "install":
        ok, msg = install_tor_browser(on_progress=lambda m: print(f"  {m}"))
        print(msg)
        return 0 if ok else 1
    if action == "launch":
        if vpn_country:
            state = manager.load_state()
            if not state.connected:
                print(f"Connecting PokoNet VPN ({vpn_country}) first for Tor-over-VPN...")
                ok_vpn, msg_vpn, _ = manager.connect_country(
                    country_query=vpn_country,
                    use_pkexec=False,
                    block_ipv6=True,
                )
                print(msg_vpn)
                if not ok_vpn:
                    return 1
        exe, _ = find_tor_browser()
        if not exe:
            print("Tor Browser is not installed yet. Installing official release...")
            ok_inst, msg_inst = install_tor_browser(on_progress=lambda m: print(f"  {m}"))
            print(msg_inst)
            if not ok_inst:
                return 1
        ok, msg = launch_tor_browser()
        print(msg)
        return 0 if ok else 1
    return 1


def _cmd_speedtest() -> int:
    res = run_speedtest(on_progress=lambda m: print(f"  {m}"))
    print("=== PokoNet Speedtest ===")
    print(f"Download : {res.download_mbps:.2f} Mbps")
    print(f"Upload   : {res.upload_mbps:.2f} Mbps")
    print(f"Ping     : {res.ping.format_short()}")
    if res.error:
        print(f"Note     : {res.error}")
    return 0


def _cmd_ports() -> int:
    ports = get_listening_ports()
    if not ports:
        print("No listening ports detected.")
        return 0
    print(f"{'Exposure':<19}  {'Proto':<5}  {'Port':<6}  {'Bind IP':<18}  Process")
    print("-" * 78)
    for p in ports:
        print(
            f"{p.exposure:<19}  {p.protocol:<5}  {p.port:<6}  "
            f"{p.bind_address[:18]:<18}  {p.process}"
        )
    return 0


def _cmd_wifi() -> int:
    nets = scan_wifi_channels()
    if not nets:
        print("No Wi-Fi networks detected.")
        return 0
    print(f"{'Act':<3}  {'SSID':<24}  {'Ch':>3}  {'Band':<7}  {'Rate':<11}  {'Sig':>4}  Security")
    print("-" * 76)
    for n in nets:
        mark = "*" if n.in_use else " "
        print(
            f" {mark}   {n.ssid[:24]:<24}  {n.channel:>3}  {n.band:<7}  "
            f"{n.rate[:11]:<11}  {n.signal:>3}%  {n.security}"
        )
    return 0


def _cmd_adblock(action: str) -> int:
    bl = BlocklistManager()
    if action == "status":
        print(
            f"Ad & Tracker Blocker: {'ENABLED' if bl.adblock_enabled else 'DISABLED'} "
            f"(custom blocked: {len(bl.custom_blocked)}, whitelist: {len(bl.whitelist)})"
        )
        return 0
    bl.set_adblock(action == "on")
    print(f"Ad & Tracker Blocker {'ENABLED' if action == 'on' else 'DISABLED'}.")
    return 0


def _cmd_block(manager: VpnManager, domain: str, block: bool) -> int:
    bl = BlocklistManager()
    if block:
        d = bl.block_domain(domain)
        ok, sync_msg = manager.sync_hosts_blocklist()
        print(f"Blocked '{d}' on PokoNet (LAN DNS + This PC). {sync_msg}")
    else:
        d = bl.unblock_domain(domain)
        ok, sync_msg = manager.sync_hosts_blocklist()
        print(f"Unblocked '{d}' on PokoNet (LAN DNS + This PC). {sync_msg}")
    return 0


def _cmd_blocklist() -> int:
    bl = BlocklistManager()
    print(f"Ad & Tracker Blocker: {'ENABLED' if bl.adblock_enabled else 'DISABLED'}")
    if not bl.custom_blocked:
        print("Custom Blocked Domains: (none)")
        return 0
    print(f"Custom Blocked Domains ({len(bl.custom_blocked)}):")
    for dom in sorted(bl.custom_blocked):
        print(f"  - {dom}")
    return 0


def _cmd_connections() -> int:
    conns = get_active_app_connections()
    if not conns:
        print("No active non-loopback connections detected.")
        return 0
    print(f"{'App / Process':<22}  {'PID':>7}  {'Proto':<5}  {'Remote IP':<32}  Port")
    print("-" * 78)
    for c in conns:
        print(
            f"{c.process[:22]:<22}  {c.pid:>7}  {c.protocol:<5}  "
            f"{c.remote_addr[:32]:<32}  {c.remote_port}"
        )
    return 0


def _interactive_menu(manager: VpnManager) -> int:
    print(f"=== PokoNet v{__version__} — Free Multi-Country VPN ===")
    _cmd_status(manager, include_ip=True)
    print("\nFetching available countries...")
    try:
        countries = manager.list_countries(source="all", force_refresh=False)
    except Exception as exc:
        print(f"Error loading servers: {exc}", file=sys.stderr)
        return 1

    if not countries:
        print("No servers found.")
        return 1

    print()
    for idx, c in enumerate(countries, start=1):
        speed = f"{c.top_speed_mbps:.1f} Mbps" if c.top_speed_mbps > 0 else "custom"
        print(
            f"  {idx:>2}. [{c.country_code}] {c.country_name:<22} "
            f"({c.server_count} servers, top {speed})"
        )

    print("\nOptions: enter a number or country code (e.g. JP, US), 'd' to disconnect, 'q' to quit.")
    try:
        choice = input("Select > ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return 0

    if not choice or choice.lower() == "q":
        return 0
    if choice.lower() == "d":
        return _cmd_disconnect(manager)

    if choice.isdigit():
        idx = int(choice) - 1
        if 0 <= idx < len(countries):
            target = countries[idx].country_code
        else:
            print("Invalid selection number.")
            return 1
    else:
        target = choice

    return _cmd_connect(
        manager,
        country=target,
        source="all",
        server_index=None,
        retries=3,
        refresh=False,
        verbose=False,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pokonet",
        description="Free multi-country OpenVPN client for Ubuntu (VPNGate + custom .ovpn).",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command")

    p_countries = sub.add_parser("countries", aliases=["list"], help="List available countries")
    p_countries.add_argument("--source", choices=("all", "vpngate", "custom"), default="all")
    p_countries.add_argument("--refresh", action="store_true", help="Bypass 10-min cache")

    p_servers = sub.add_parser("servers", help="List servers in a country (ranked fastest first)")
    p_servers.add_argument("country", help="Country code (e.g. JP, US) or name")
    p_servers.add_argument("--source", choices=("all", "vpngate", "custom"), default="all")
    p_servers.add_argument("--refresh", action="store_true")
    p_servers.add_argument("--limit", type=int, default=15)

    p_connect = sub.add_parser("connect", help="Connect to the fastest server in a country")
    p_connect.add_argument("country", help="Country code (e.g. JP, US) or name")
    p_connect.add_argument("--source", choices=("all", "vpngate", "custom"), default="all")
    p_connect.add_argument("--server-index", type=int, default=None, help="Connect to specific server index")
    p_connect.add_argument("--retries", type=int, default=3, help="Auto-fallback attempts (default: 3)")
    p_connect.add_argument("--refresh", action="store_true")
    p_connect.add_argument("--killswitch", action="store_true", help="Enable strict nftables kill switch")
    p_connect.add_argument("--no-ipv6-block", action="store_true", help="Do not block IPv6 while connected")
    p_connect.add_argument("-v", "--verbose", action="store_true", help="Show full OpenVPN logs")

    sub.add_parser("disconnect", help="Disconnect active VPN tunnel")

    p_status = sub.add_parser("status", help="Show VPN status, ping, DNS, and network summary")
    p_status.add_argument("--no-ip", action="store_true", help="Skip online IP and ping checks")

    p_netinfo = sub.add_parser("netinfo", help="Show full local & VPN network diagnostics")
    p_netinfo.add_argument("--no-ping", action="store_true", help="Skip live ping test")

    p_devices = sub.add_parser("devices", help="List LAN devices & detect unknown intruders")
    p_devices.add_argument("--scan", action="store_true", help="Run active ping sweep across local subnet")
    p_devices.add_argument("--all", action="store_true", dest="include_virtual", help="Include Docker/virtual bridges")
    p_devices.add_argument("--trust", dest="trust_mac", default=None, help="Mark a MAC address as trusted")
    p_devices.add_argument("--name", dest="trust_name", default=None, help="Nickname for --trust MAC")

    p_hist = sub.add_parser("history", help="View or search recorded website/domain history")
    p_hist.add_argument("--device", default="", help="Filter by LAN device IP (e.g. 192.168.2.25)")
    p_hist.add_argument("--search", default="", help="Filter by domain or IP substring")
    p_hist.add_argument("--limit", type=int, default=50)
    p_hist.add_argument("--clear", action="store_true", help="Clear saved domain history")

    p_landns = sub.add_parser("landns", help="Start/stop all-devices LAN DNS website logger (port 53)")
    p_landns.add_argument("action", choices=("start", "stop", "status"))

    p_tor = sub.add_parser("tor", help="Install or launch Tor Browser (optional Tor-over-VPN)")
    p_tor.add_argument("action", choices=("status", "install", "launch"))
    p_tor.add_argument("--vpn", dest="vpn_country", default=None, help="Connect PokoNet VPN country first (e.g. JP)")

    sub.add_parser("speedtest", help="Run Download, Upload, and Ping internet speed test")
    sub.add_parser("ports", help="List open listening ports & LAN exposure on this PC")
    sub.add_parser("wifi", help="Analyze nearby Wi-Fi channels, bands, and signal strength")

    p_ab = sub.add_parser("adblock", help="Toggle network-wide Ad & Tracker Blocker on LAN DNS")
    p_ab.add_argument("action", choices=("on", "off", "status"))

    p_blk = sub.add_parser("block", help="Block a custom domain on LAN DNS")
    p_blk.add_argument("domain", help="Domain to block (e.g. tiktok.com)")

    p_ublk = sub.add_parser("unblock", help="Unblock a domain on LAN DNS & this PC")
    p_ublk.add_argument("domain", help="Domain to unblock")

    sub.add_parser("blocklist", help="List all currently blocked domains")

    sub.add_parser("connections", help="Show active outbound app connections on this PC")

    sub.add_parser("leaktest", help="Run IPv4, IPv6, and DNS leak audit")

    p_ks = sub.add_parser("killswitch", help="Control strict nftables Kill Switch")
    p_ks.add_argument("action", choices=("on", "off", "status"))

    p_imp = sub.add_parser("import", help="Import Proton VPN Free or custom .ovpn configs")
    p_imp.add_argument("files", nargs="+", help="Path(s) to .ovpn files")
    p_imp.add_argument("--user", dest="username", default=None, help="OpenVPN username")
    p_imp.add_argument("--pass", dest="password", default=None, help="OpenVPN password")

    sub.add_parser("gui", help="Launch the lightweight GTK 3 Desktop GUI")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    manager = VpnManager()

    if args.command is None:
        return _interactive_menu(manager)
    if args.command in ("countries", "list"):
        return _cmd_countries(manager, source=args.source, refresh=args.refresh)
    if args.command == "servers":
        return _cmd_servers(
            manager,
            country=args.country,
            source=args.source,
            refresh=args.refresh,
            limit=args.limit,
        )
    if args.command == "connect":
        return _cmd_connect(
            manager,
            country=args.country,
            source=args.source,
            server_index=args.server_index,
            retries=args.retries,
            refresh=args.refresh,
            verbose=args.verbose,
            block_ipv6=not args.no_ipv6_block,
            enable_killswitch=args.killswitch,
        )
    if args.command == "disconnect":
        return _cmd_disconnect(manager)
    if args.command == "status":
        return _cmd_status(manager, include_ip=not args.no_ip)
    if args.command == "netinfo":
        return _cmd_netinfo(no_ping=args.no_ping)
    if args.command == "devices":
        return _cmd_devices(
            active_sweep=args.scan,
            include_virtual=args.include_virtual,
            trust_mac=args.trust_mac,
            trust_name=args.trust_name,
        )
    if args.command == "history":
        return _cmd_history(
            search=args.search,
            limit=args.limit,
            clear=args.clear,
            device_ip=args.device,
        )
    if args.command == "landns":
        return _cmd_landns(manager, args.action)
    if args.command == "tor":
        return _cmd_tor(manager, args.action, vpn_country=args.vpn_country)
    if args.command == "speedtest":
        return _cmd_speedtest()
    if args.command == "ports":
        return _cmd_ports()
    if args.command == "wifi":
        return _cmd_wifi()
    if args.command == "adblock":
        return _cmd_adblock(args.action)
    if args.command == "block":
        return _cmd_block(manager, args.domain, block=True)
    if args.command == "unblock":
        return _cmd_block(manager, args.domain, block=False)
    if args.command == "blocklist":
        return _cmd_blocklist()
    if args.command == "connections":
        return _cmd_connections()
    if args.command == "leaktest":
        return _cmd_leaktest(manager)
    if args.command == "killswitch":
        return _cmd_killswitch(manager, args.action)
    if args.command == "import":
        return _cmd_import(manager, args.files, args.username, args.password)
    if args.command == "gui":
        from .gui import run_gui

        return run_gui()

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
