"""VPN connection lifecycle manager for pokonet."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable

from .custom_configs import USER_CONFIGS_DIR, load_custom_servers
from .ip_check import get_public_ip_info
from .lan_dns import DEFAULT_BLOCKLIST_PATH, DEFAULT_LAN_HISTORY_PATH
from .models import ConnectionState, CountrySummary, IpInfo, VpnServer
from .netinfo import get_default_route, get_interface_details
from .ovpn_sanitizer import write_sanitized_ovpn
from .vpngate import DEFAULT_CACHE_PATH, get_vpngate_servers, rank_servers

RUN_DIR = Path.home() / ".cache" / "pokonet" / "run"
STATE_FILE = RUN_DIR / "state.json"
PID_FILE = RUN_DIR / "openvpn.pid"
LOG_FILE = RUN_DIR / "openvpn.log"
ACTIVE_OVPN_FILE = RUN_DIR / "active.ovpn"
PASSWORDLESS_HELPER = Path("/usr/local/lib/pokonet/pokonet-helper")
INSTALL_HELPER_CMD = "sudo ./scripts/install-passwordless.sh"

LogCallback = Callable[[str], None]


def is_pid_alive(pid: int | None) -> bool:
    """Return True if process with PID exists (even if owned by root)."""
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists, owned by root
        return True
    except OSError:
        return False


class VpnManager:
    """High-level interface to discover servers and manage OpenVPN tunnels."""

    def __init__(
        self,
        run_dir: Path = RUN_DIR,
        cache_path: Path = DEFAULT_CACHE_PATH,
        custom_dirs: list[Path] | None = None,
    ) -> None:
        self.run_dir = run_dir
        self.state_file = run_dir / "state.json"
        self.pid_file = run_dir / "openvpn.pid"
        self.lan_dns_pid_file = run_dir / "lan_dns.pid"
        self.log_file = run_dir / "openvpn.log"
        self.active_ovpn_file = run_dir / "active.ovpn"
        self.cache_path = cache_path
        self.custom_dirs = custom_dirs

    def list_servers(
        self,
        source: str = "all",
        force_refresh: bool = False,
    ) -> list[VpnServer]:
        """Return available servers from selected source(s)."""
        servers: list[VpnServer] = []
        if source in ("all", "custom"):
            servers.extend(load_custom_servers(self.custom_dirs))
        if source in ("all", "vpngate"):
            try:
                servers.extend(
                    get_vpngate_servers(
                        cache_path=self.cache_path,
                        force_refresh=force_refresh,
                    )
                )
            except Exception:
                if source == "vpngate":
                    raise
        return servers

    def list_countries(
        self,
        source: str = "all",
        force_refresh: bool = False,
    ) -> list[CountrySummary]:
        """Group available servers by country, sorted by server count and top speed."""
        servers = self.list_servers(source=source, force_refresh=force_refresh)
        grouped: dict[str, list[VpnServer]] = defaultdict(list)
        for srv in servers:
            grouped[srv.country_code].append(srv)

        summaries: list[CountrySummary] = []
        for code, group in grouped.items():
            # Prefer a non-empty country name
            name = next((s.country_name for s in group if s.country_name), code)
            top_speed = max((s.speed_mbps for s in group), default=0.0)
            pings = [s.ping_ms for s in group if s.ping_ms is not None]
            best_ping = min(pings) if pings else None
            sources = sorted({s.source for s in group})
            summaries.append(
                CountrySummary(
                    country_code=code,
                    country_name=name,
                    server_count=len(group),
                    top_speed_mbps=top_speed,
                    best_ping_ms=best_ping,
                    sources=sources,
                )
            )

        summaries.sort(
            key=lambda c: (c.server_count, c.top_speed_mbps, c.country_name),
            reverse=True,
        )
        return summaries

    def filter_servers_by_country(
        self,
        country_query: str,
        source: str = "all",
        force_refresh: bool = False,
    ) -> list[VpnServer]:
        """Match servers by exact 2-letter country code or country name."""
        query = country_query.strip().lower()
        servers = self.list_servers(source=source, force_refresh=force_refresh)
        if len(query) == 2:
            matches = [s for s in servers if s.country_code.lower() == query]
        else:
            matches = [
                s
                for s in servers
                if s.country_code.lower() == query
                or s.country_name.lower() == query
                or query in s.country_name.lower()
            ]
        # Custom configs first if explicitly custom-only, otherwise rank VPNGate by speed
        custom_list = [s for s in matches if s.source == "custom"]
        vpngate_list = rank_servers([s for s in matches if s.source == "vpngate"])
        return custom_list + vpngate_list

    def load_state(self) -> ConnectionState:
        """Load persisted connection state and verify PID liveness."""
        if not self.state_file.exists():
            return ConnectionState(connected=False)
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            state = ConnectionState.from_dict(data)
        except Exception:
            return ConnectionState(connected=False)

        if state.connected and not is_pid_alive(state.pid):
            state.connected = False
            self._clear_state()
        return state

    def _save_state(self, state: ConnectionState) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(
            json.dumps(state.to_dict(), indent=2), encoding="utf-8"
        )

    def _clear_state(self) -> None:
        for path in (self.state_file, self.pid_file):
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass

    def _has_passwordless_helper(self) -> bool:
        return PASSWORDLESS_HELPER.is_file() and os.access(PASSWORDLESS_HELPER, os.X_OK)

    def _elevation_prefix(self, use_pkexec: bool) -> list[str]:
        if os.geteuid() == 0:
            return []
        return ["pkexec"] if use_pkexec else ["sudo"]

    def _build_start_cmd(self, use_pkexec: bool) -> list[str]:
        if self._has_passwordless_helper():
            prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            return prefix + [
                str(PASSWORDLESS_HELPER),
                "start",
                str(self.active_ovpn_file),
                str(self.pid_file),
                str(self.log_file),
            ]
        return self._elevation_prefix(use_pkexec) + [
            "/usr/sbin/openvpn",
            "--config",
            str(self.active_ovpn_file),
            "--dns-updown",
            "force",
            "--daemon",
            "pokonet",
            "--writepid",
            str(self.pid_file),
            "--log",
            str(self.log_file),
        ]

    def _run_helper(
        self, args: list[str], use_pkexec: bool = False, timeout: int = 15
    ) -> tuple[bool, str]:
        """Run a privileged subcommand via pokonet-helper if installed."""
        if not self._has_passwordless_helper():
            return (
                False,
                f"Passwordless helper not installed. Run: {INSTALL_HELPER_CMD}",
            )
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
        cmd = prefix + [str(PASSWORDLESS_HELPER)] + args
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except Exception as exc:
            return False, str(exc)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or "Helper failed").strip()
        return True, (proc.stdout or "").strip()

    def set_ipv6_block(self, block: bool, use_pkexec: bool = False) -> tuple[bool, str]:
        """Enable or disable kernel-level IPv6 leak blocking."""
        if self._has_passwordless_helper():
            action = "ipv6-block" if block else "ipv6-restore"
            ok, out = self._run_helper([action], use_pkexec=use_pkexec)
            return ok, ("IPv6 leak block enabled." if block else "IPv6 restored.") if ok else out

        val = "1" if block else "0"
        prefix = self._elevation_prefix(use_pkexec)
        for key in (
            "net.ipv6.conf.all.disable_ipv6",
            "net.ipv6.conf.default.disable_ipv6",
        ):
            proc = subprocess.run(
                prefix + ["/usr/sbin/sysctl", "-w", f"{key}={val}"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode != 0:
                return False, (proc.stderr or "sysctl failed").strip()
        return True, ("IPv6 leak block enabled." if block else "IPv6 restored.")

    def set_killswitch(
        self,
        enabled: bool,
        vpn_ip: str | None = None,
        use_pkexec: bool = False,
    ) -> tuple[bool, str]:
        """Enable or disable the isolated nftables Kill Switch."""
        if enabled:
            args = ["killswitch-on"] + ([vpn_ip] if vpn_ip else [])
            ok, out = self._run_helper(args, use_pkexec=use_pkexec)
            return ok, ("Kill Switch ACTIVE (non-VPN traffic blocked)." if ok else out)
        ok, out = self._run_helper(["killswitch-off"], use_pkexec=use_pkexec)
        return ok, ("Kill Switch disabled." if ok else out)

    def is_killswitch_active(self) -> bool:
        if not self._has_passwordless_helper():
            return False
        ok, out = self._run_helper(["killswitch-status"])
        return ok and out.strip() == "ACTIVE"

    def start_lan_dns(self) -> tuple[bool, str, str]:
        """Start the all-devices LAN DNS forwarding logger on the PC's private LAN IP."""
        dev, _gw, pref_ip = get_default_route()
        local_ip, _sub, _mac, _vdev, _vip = get_interface_details(dev)
        bind_ip = local_ip if local_ip != "Unknown" else pref_ip
        if not bind_ip or bind_ip == "Unknown":
            return False, "Could not determine local LAN IP address.", ""

        self.run_dir.mkdir(parents=True, exist_ok=True)
        DEFAULT_LAN_HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
        ok, out = self._run_helper(
            [
                "lan-dns-start",
                bind_ip,
                str(self.lan_dns_pid_file),
                str(DEFAULT_LAN_HISTORY_PATH),
            ]
        )
        if ok:
            return (
                True,
                f"LAN DNS Logger ACTIVE on {bind_ip}:53 (Set Router Primary DNS: {bind_ip}, Secondary: 1.1.1.1)",
                bind_ip,
            )
        return False, out, bind_ip

    def stop_lan_dns(self) -> tuple[bool, str]:
        """Stop the LAN DNS forwarding logger."""
        ok, out = self._run_helper(["lan-dns-stop", str(self.lan_dns_pid_file)])
        return ok, ("LAN DNS Logger stopped." if ok else out)

    def is_lan_dns_active(self) -> bool:
        if not self._has_passwordless_helper():
            return False
        ok, out = self._run_helper(["lan-dns-status", str(self.lan_dns_pid_file)])
        return ok and out.strip() == "ACTIVE"

    def sync_hosts_blocklist(self, blocklist_path: Path = DEFAULT_BLOCKLIST_PATH) -> tuple[bool, str]:
        """Sync custom blocked domains into /etc/hosts so blocking applies immediately on this PC."""
        if not self._has_passwordless_helper():
            return False, "Helper not installed; blocking applies to LAN DNS only."
        ok, out = self._run_helper(["sync-hosts", str(blocklist_path)])
        return ok, ("Synced /etc/hosts & flushed DNS cache." if ok else out)

    def import_ovpn_files(
        self,
        file_paths: list[str],
        username: str | None = None,
        password: str | None = None,
        dest_dir: Path | None = None,
    ) -> tuple[int, Path]:
        """Import .ovpn files and optional OpenVPN credentials into user configs dir."""
        target_dir = dest_dir or USER_CONFIGS_DIR
        target_dir.mkdir(parents=True, exist_ok=True)
        imported = 0
        for raw_path in file_paths:
            src = Path(raw_path).expanduser().resolve()
            if src.is_file() and src.suffix.lower() == ".ovpn":
                dst = target_dir / src.name
                shutil.copy2(src, dst)
                os.chmod(dst, 0o600)
                imported += 1

        if username and password:
            auth_path = target_dir / "auth.txt"
            auth_path.write_text(f"{username.strip()}\n{password.strip()}\n", encoding="utf-8")
            os.chmod(auth_path, 0o600)

        return imported, target_dir

    def connect_server(
        self,
        server: VpnServer,
        use_pkexec: bool = False,
        timeout_seconds: int = 18,
        block_ipv6: bool = True,
        enable_killswitch: bool = False,
        on_log: LogCallback | None = None,
    ) -> tuple[bool, str]:
        """Connect to a single VpnServer via OpenVPN 2.7."""
        log = on_log or (lambda _msg: None)

        # Disconnect existing tunnel first if active
        current = self.load_state()
        if current.connected:
            log("Disconnecting existing VPN session first...")
            self.disconnect(use_pkexec=use_pkexec, on_log=log)

        if block_ipv6 and self._has_passwordless_helper():
            ok_v6, msg_v6 = self.set_ipv6_block(True, use_pkexec=use_pkexec)
            log(f"IPv6 Protection: {msg_v6}")

        if enable_killswitch and self._has_passwordless_helper():
            ok_ks, msg_ks = self.set_killswitch(
                True, vpn_ip=server.ip, use_pkexec=use_pkexec
            )
            log(f"Kill Switch: {msg_ks}")

        self.run_dir.mkdir(parents=True, exist_ok=True)
        write_sanitized_ovpn(
            server, self.active_ovpn_file, enable_dns_protection=True
        )

        # Pre-create log and pid files with readable permissions so the user can read them
        for fpath in (self.log_file, self.pid_file):
            fpath.write_text("", encoding="utf-8")
            os.chmod(fpath, 0o644)

        cmd = self._build_start_cmd(use_pkexec)

        log(f"Starting OpenVPN for {server.display_label}...")
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            return False, "Timed out waiting for elevation or OpenVPN startup."
        except OSError as exc:
            return False, f"Failed to launch OpenVPN: {exc}"

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            return False, f"OpenVPN failed to start (exit {proc.returncode}): {err}"

        # Wait for PID file and monitor log for connection completion
        deadline = time.monotonic() + timeout_seconds
        seen_lines = 0
        pid: int | None = None

        while time.monotonic() < deadline:
            if pid is None and self.pid_file.exists():
                pid_text = self.pid_file.read_text(encoding="utf-8").strip()
                if pid_text.isdigit():
                    pid = int(pid_text)

            if self.log_file.exists():
                lines = self.log_file.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
                for new_line in lines[seen_lines:]:
                    log(new_line)
                    if "Initialization Sequence Completed" in new_line:
                        self._save_state(
                            ConnectionState(
                                connected=True,
                                pid=pid,
                                server=server.to_summary_dict(),
                                started_at=time.time(),
                                log_path=str(self.log_file),
                                config_path=str(self.active_ovpn_file),
                            )
                        )
                        return True, f"Connected to {server.display_label}"
                    if (
                        "AUTH_FAILED" in new_line
                        or "Exiting due to fatal error" in new_line
                        or "TLS Error: TLS handshake failed" in new_line
                        or "Connection refused" in new_line
                    ):
                        self._terminate_pid(pid, use_pkexec=use_pkexec)
                        return False, f"Connection failed: {new_line.strip()}"
                seen_lines = len(lines)

            if pid is not None and not is_pid_alive(pid):
                return False, "OpenVPN exited unexpectedly before completing handshake."

            time.sleep(0.5)

        # Timeout reached — clean up process
        self._terminate_pid(pid, use_pkexec=use_pkexec)
        return False, f"Timed out after {timeout_seconds}s connecting to {server.hostname}."

    def connect_country(
        self,
        country_query: str,
        source: str = "all",
        use_pkexec: bool = False,
        max_retries: int = 3,
        server_index: int | None = None,
        force_refresh: bool = False,
        block_ipv6: bool = True,
        enable_killswitch: bool = False,
        on_log: LogCallback | None = None,
    ) -> tuple[bool, str, VpnServer | None]:
        """Connect to the fastest server in a country with automatic fallback."""
        log = on_log or (lambda _msg: None)
        candidates = self.filter_servers_by_country(
            country_query, source=source, force_refresh=force_refresh
        )
        if not candidates:
            return False, f"No servers found matching '{country_query}'.", None

        if server_index is not None:
            if server_index < 0 or server_index >= len(candidates):
                return (
                    False,
                    f"Server index {server_index} out of range (0..{len(candidates) - 1}).",
                    None,
                )
            chosen = candidates[server_index]
            ok, msg = self.connect_server(
                chosen,
                use_pkexec=use_pkexec,
                block_ipv6=block_ipv6,
                enable_killswitch=enable_killswitch,
                on_log=log,
            )
            return ok, msg, (chosen if ok else None)

        if use_pkexec and not self._has_passwordless_helper():
            log(
                "Note: Passwordless helper not installed yet — limiting to 1 attempt to avoid repeated password prompts. "
                f"Run: {INSTALL_HELPER_CMD}"
            )
            max_retries = 1

        attempts = min(max_retries, len(candidates))
        last_error = "No servers attempted."
        for idx in range(attempts):
            candidate = candidates[idx]
            log(
                f"Attempt {idx + 1}/{attempts}: trying {candidate.display_label}..."
            )
            ok, msg = self.connect_server(
                candidate,
                use_pkexec=use_pkexec,
                block_ipv6=block_ipv6,
                enable_killswitch=enable_killswitch,
                on_log=log,
            )
            if ok:
                return True, msg, candidate
            last_error = msg
            log(f"Server {candidate.hostname} failed ({msg}). Trying next...")

        return False, f"All {attempts} server(s) failed. Last error: {last_error}", None

    def _terminate_pid(self, pid: int | None, use_pkexec: bool = False) -> bool:
        if not pid or not is_pid_alive(pid):
            self._clear_state()
            return True

        if self._has_passwordless_helper() and self.pid_file.exists():
            prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            cmd = prefix + [str(PASSWORDLESS_HELPER), "stop", str(self.pid_file)]
            try:
                subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            except Exception:
                return False
            self._clear_state()
            return not is_pid_alive(pid)

        cmd = self._elevation_prefix(use_pkexec) + ["kill", "-TERM", str(pid)]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except Exception:
            return False

        # Wait up to 5 seconds for graceful teardown (so dns-updown restores DNS)
        for _ in range(10):
            if not is_pid_alive(pid):
                self._clear_state()
                return True
            time.sleep(0.5)

        # Force kill if still alive
        kill_cmd = self._elevation_prefix(use_pkexec) + ["kill", "-KILL", str(pid)]
        subprocess.run(kill_cmd, capture_output=True, text=True, timeout=15)
        self._clear_state()
        return not is_pid_alive(pid)

    def disconnect(
        self,
        use_pkexec: bool = False,
        restore_ipv6: bool = True,
        disable_killswitch: bool = True,
        on_log: LogCallback | None = None,
    ) -> tuple[bool, str]:
        """Disconnect the active VPN tunnel, restore DNS/IPv6, and disable Kill Switch."""
        log = on_log or (lambda _msg: None)
        state = self.load_state()
        ok = True
        if state.connected and state.pid:
            log(f"Stopping OpenVPN (PID {state.pid})...")
            ok = self._terminate_pid(state.pid, use_pkexec=use_pkexec)
        else:
            self._clear_state()

        if disable_killswitch and self.is_killswitch_active():
            self.set_killswitch(False, use_pkexec=use_pkexec)
            log("Kill Switch disabled.")

        if restore_ipv6 and self._has_passwordless_helper():
            self.set_ipv6_block(False, use_pkexec=use_pkexec)
            log("IPv6 restored.")

        if ok:
            return True, "Disconnected cleanly and restored DNS & IPv6."
        return False, f"Failed to stop OpenVPN process {state.pid}."

    def get_status(
        self, include_ip: bool = True
    ) -> tuple[ConnectionState, IpInfo | None]:
        """Return current connection state and optional live public IP info."""
        state = self.load_state()
        ip_info = get_public_ip_info() if include_ip else None
        return state, ip_info
