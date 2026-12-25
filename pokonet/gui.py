"""Full Network & VPN Control Panel Desktop GUI (GTK 3) for pokonet."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import threading
import time

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

from . import __version__
from .activity import (
    DeviceWatchlist,
    DomainHistoryStore,
    get_active_app_connections,
    parse_resolvectl_monitor_line,
)
from .firewall_tab import FirewallTab
from .ip_check import get_public_ip_info
from .lan_dns import BlocklistManager, LanDomainHistoryStore
from .manager import PASSWORDLESS_HELPER, VpnManager
from .models import CountrySummary, VpnServer
from .netinfo import (
    format_bytes,
    get_listening_ports,
    get_network_overview,
    measure_ping,
    read_interface_bytes,
    run_leak_audit,
    run_speedtest,
    scan_lan_devices,
    scan_wifi_channels,
)
from .tor_browser import (
    find_tor_browser,
    format_tor_action_label,
    install_tor_browser,
    launch_tor_browser,
)

ICON_PATH = Path(__file__).resolve().parent.parent / "assets" / "pokonet.svg"


class PokoNetWindow(Gtk.Window):
    """Main GTK 3 Network & VPN Control Panel window."""

    def __init__(self, manager: VpnManager | None = None) -> None:
        super().__init__(title=f"PokoNet v{__version__} — Network & VPN Control Panel")
        self.set_default_size(840, 680)
        self.set_border_width(10)
        if ICON_PATH.is_file():
            try:
                self.set_icon_from_file(str(ICON_PATH))
            except Exception:
                pass

        self.manager = manager or VpnManager()
        self.history_store = DomainHistoryStore()
        self.lan_history_store = LanDomainHistoryStore()
        self.blocklist = BlocklistManager()
        self.watchlist = DeviceWatchlist()
        self._ip_to_label: dict[str, str] = {}
        self._dns_proc: subprocess.Popen | None = None
        self._dns_tracking = False
        self._lan_dns_active = False
        self._countries: list[CountrySummary] = []
        self._servers_for_country: list[VpnServer] = []
        self._busy = False
        self._vpn_connected = False
        self._vpn_country = ""
        self._vpn_server_label = ""
        self._tor_launched_over_vpn = False

        # Throughput tracking state
        self._active_iface = ""
        self._local_ip = ""
        self._vpn_iface = ""
        self._last_rx = 0
        self._last_tx = 0
        self._last_sample_time = 0.0
        self._last_gateway = ""

        self._build_ui()
        self._refresh_all_async(include_ping=True)
        self._load_countries_async(force_refresh=False)
        self._scan_devices_async(active_sweep=False)
        self._refresh_history_table()
        self._refresh_apps_async()
        self._refresh_ports_async()
        self._refresh_wifi_async()

        # Live throughput timer every 2 seconds & LAN DNS history poll every 4 seconds
        GLib.timeout_add_seconds(2, self._poll_throughput)
        GLib.timeout_add_seconds(4, self._poll_lan_history)
        self.connect("destroy", self._on_window_destroy)

    def _build_ui(self) -> None:
        # --- HeaderBar with StackSwitcher ---
        header = Gtk.HeaderBar()
        header.set_show_close_button(True)

        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.SLIDE_LEFT_RIGHT)
        self.stack.set_transition_duration(180)

        switcher = Gtk.StackSwitcher()
        switcher.set_stack(self.stack)
        header.set_custom_title(switcher)

        self.btn_refresh = Gtk.Button(label="Refresh All")
        self.btn_refresh.connect("clicked", self._on_refresh_all_clicked)
        header.pack_end(self.btn_refresh)
        self.set_titlebar(header)

        self.add(self.stack)

        # Build the 6 control panel tabs (VPN & Tor merged into one layered panel)
        self.stack.add_titled(self._build_vpn_tab(), "vpn", "VPN & Tor")
        self.stack.add_titled(self._build_privacy_tab(), "privacy", "Privacy")
        self.firewall_tab = FirewallTab(
            parent_window=self,
            on_log=self._append_log,
            on_open_privacy_tab=lambda: self.stack.set_visible_child_name("privacy"),
        )
        self.stack.add_titled(self.firewall_tab, "firewall", "Firewall")
        self.stack.add_titled(self._build_network_tab(), "network", "Network")
        self.stack.add_titled(self._build_devices_tab(), "devices", "Devices")
        self.stack.add_titled(self._build_activity_tab(), "activity", "History")

    # ------------------------------------------------------------------
    # Tab 1: Unified VPN + Tor Control (Layer 1: VPN, Layer 2: Tor over VPN)
    # ------------------------------------------------------------------
    def _build_vpn_tab(self) -> Gtk.Widget:
        scroll_root = Gtk.ScrolledWindow()
        scroll_root.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_border_width(6)
        scroll_root.add(box)

        # Status Card
        status_frame = Gtk.Frame(label="Connection Overview")
        sgrid = Gtk.Grid(column_spacing=12, row_spacing=6)
        sgrid.set_border_width(10)
        status_frame.add(sgrid)

        self.lbl_status = Gtk.Label()
        self.lbl_status.set_xalign(0)
        self.lbl_status.set_markup("<b>Status:</b> Checking...")
        sgrid.attach(self.lbl_status, 0, 0, 2, 1)

        self.lbl_route = Gtk.Label()
        self.lbl_route.set_xalign(0)
        self.lbl_route.set_line_wrap(True)
        self.lbl_route.set_markup("<b>Route:</b> Checking...")
        sgrid.attach(self.lbl_route, 0, 1, 2, 1)

        self.lbl_server = Gtk.Label(label="Server: None")
        self.lbl_server.set_xalign(0)
        self.lbl_server.set_hexpand(True)
        self.lbl_server.set_ellipsize(3)
        sgrid.attach(self.lbl_server, 0, 2, 2, 1)

        self.lbl_ip = Gtk.Label(label="Public IP: Checking...")
        self.lbl_ip.set_xalign(0)
        self.lbl_ip.set_selectable(True)
        sgrid.attach(self.lbl_ip, 0, 3, 2, 1)

        self.lbl_quick_ping = Gtk.Label(label="Ping: Measuring...")
        self.lbl_quick_ping.set_xalign(0)
        sgrid.attach(self.lbl_quick_ping, 0, 4, 1, 1)

        self.lbl_quick_speed = Gtk.Label(label="Traffic: ↓ 0 B/s  ↑ 0 B/s")
        self.lbl_quick_speed.set_xalign(0)
        sgrid.attach(self.lbl_quick_speed, 1, 4, 1, 1)

        self.lbl_quick_lan = Gtk.Label(label="Network: Checking...")
        self.lbl_quick_lan.set_xalign(0)
        sgrid.attach(self.lbl_quick_lan, 0, 5, 2, 1)

        box.pack_start(status_frame, False, False, 0)

        # Layer 1: Country & VPN Server Selection Card
        sel_frame = Gtk.Frame(label="Layer 1 — VPN Tunnel (Country & Server)")
        l1_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        l1_box.set_border_width(10)
        sel_frame.add(l1_box)

        grid = Gtk.Grid(column_spacing=10, row_spacing=8)
        l1_box.pack_start(grid, False, False, 0)

        lbl_src = Gtk.Label(label="Source:")
        lbl_src.set_xalign(0)
        self.combo_source = Gtk.ComboBoxText()
        for src_id, label in (
            ("all", "All (VPNGate + Custom .ovpn)"),
            ("vpngate", "VPNGate (Zero-Signup)"),
            ("custom", "Custom .ovpn (e.g. Proton VPN)"),
        ):
            self.combo_source.append(src_id, label)
        self.combo_source.set_active_id("all")
        self.combo_source.connect(
            "changed", lambda _c: self._load_countries_async(False)
        )
        grid.attach(lbl_src, 0, 0, 1, 1)
        grid.attach(self.combo_source, 1, 0, 1, 1)

        lbl_country = Gtk.Label(label="Country:")
        lbl_country.set_xalign(0)
        self.combo_country = Gtk.ComboBoxText()
        self.combo_country.set_hexpand(True)
        self.combo_country.connect("changed", self._on_country_changed)
        grid.attach(lbl_country, 0, 1, 1, 1)
        grid.attach(self.combo_country, 1, 1, 1, 1)

        lbl_srv = Gtk.Label(label="Server:")
        lbl_srv.set_xalign(0)
        self.combo_server = Gtk.ComboBoxText()
        self.combo_server.set_hexpand(True)
        grid.attach(lbl_srv, 0, 2, 1, 1)
        grid.attach(self.combo_server, 1, 2, 1, 1)

        # Layer 1 Action buttons
        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.btn_connect = Gtk.Button(label="Connect / Switch VPN")
        self.btn_connect.get_style_context().add_class("suggested-action")
        self.btn_connect.connect("clicked", self._on_connect_clicked)

        self.btn_disconnect = Gtk.Button(label="Disconnect VPN")
        self.btn_disconnect.get_style_context().add_class("destructive-action")
        self.btn_disconnect.connect("clicked", self._on_disconnect_clicked)

        self.spinner = Gtk.Spinner()

        btn_box.pack_start(self.btn_connect, True, True, 0)
        btn_box.pack_start(self.btn_disconnect, True, True, 0)
        btn_box.pack_end(self.spinner, False, False, 4)
        l1_box.pack_start(btn_box, False, False, 0)

        box.pack_start(sel_frame, False, False, 0)

        # Layer 2: Tor Browser Overlay (Tor over VPN)
        tor_frame = Gtk.Frame(label="Layer 2 — Tor Browser Overlay (Tor over VPN)")
        tbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        tbox.set_border_width(10)
        tor_frame.add(tbox)

        tor_note = Gtk.Label()
        tor_note.set_xalign(0)
        tor_note.set_line_wrap(True)
        tor_note.set_markup(
            "<b>Layered Chain:</b> You → <b>PokoNet VPN</b> (Layer 1) → <b>Tor 3-Hop Network</b> (Layer 2) → Internet\n"
            "<small>Your ISP only sees the VPN tunnel; the Tor Guard relay only sees the VPN IP. "
            "Installed in <b>~/.local/share/pokonet/tor-browser/</b> directly from torproject.org.</small>"
        )
        tbox.pack_start(tor_note, False, False, 0)

        self.lbl_tor_status = Gtk.Label(label="Checking Tor Browser...")
        self.lbl_tor_status.set_xalign(0)
        self.lbl_tor_status.set_line_wrap(True)
        tbox.pack_start(self.lbl_tor_status, False, False, 0)

        self.chk_tor_over_vpn = Gtk.CheckButton(
            label="Require Layer 1 VPN before launching Tor (Tor over VPN — recommended)"
        )
        self.chk_tor_over_vpn.set_active(True)
        self.chk_tor_over_vpn.connect(
            "toggled", lambda _c: self._refresh_tor_status_ui()
        )
        tbox.pack_start(self.chk_tor_over_vpn, False, False, 0)

        self.btn_tor_action = Gtk.Button(label="Connect VPN & Launch Tor Browser")
        self.btn_tor_action.get_style_context().add_class("suggested-action")
        self.btn_tor_action.connect("clicked", self._on_tor_action_clicked)
        tbox.pack_start(self.btn_tor_action, False, False, 0)

        box.pack_start(tor_frame, False, False, 0)

        # Collapsible Connection Log
        expander = Gtk.Expander(label="Connection Log")
        expander.set_expanded(False)
        scroll = Gtk.ScrolledWindow()
        scroll.set_min_content_height(120)
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)

        self.log_view = Gtk.TextView()
        self.log_view.set_editable(False)
        self.log_view.set_monospace(True)
        self.log_buffer = self.log_view.get_buffer()
        scroll.add(self.log_view)
        expander.add(scroll)
        box.pack_start(expander, True, True, 0)

        self._update_route_label()
        self._refresh_tor_status_ui()
        return scroll_root

    # ------------------------------------------------------------------
    # Tab 2: Privacy & Leaks (IPv6 Block, Kill Switch, Leak Audit, Importer)
    # ------------------------------------------------------------------
    def _build_privacy_tab(self) -> Gtk.Widget:
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_border_width(8)
        scroll.add(box)

        # Leak Shield Controls
        shield_frame = Gtk.Frame(label="Leak Protection Shield")
        sbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        sbox.set_border_width(10)
        shield_frame.add(sbox)

        self.chk_block_ipv6 = Gtk.CheckButton(
            label="Block IPv6 leaks automatically while VPN is connected (Recommended)"
        )
        self.chk_block_ipv6.set_active(True)
        sbox.pack_start(self.chk_block_ipv6, False, False, 0)

        self.chk_killswitch = Gtk.CheckButton(
            label="Enable Strict Firewall Kill Switch (nftables — drops all non-VPN traffic if tunnel drops)"
        )
        self.chk_killswitch.set_active(False)
        sbox.pack_start(self.chk_killswitch, False, False, 0)

        ks_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.lbl_ks_status = Gtk.Label()
        self.lbl_ks_status.set_xalign(0)
        self.lbl_ks_status.set_markup("<b>Kill Switch:</b> Checking...")
        ks_row.pack_start(self.lbl_ks_status, True, True, 0)

        self.btn_ks_off = Gtk.Button(label="Disable Kill Switch Now")
        self.btn_ks_off.connect("clicked", self._on_disable_killswitch_clicked)
        ks_row.pack_end(self.btn_ks_off, False, False, 0)
        sbox.pack_start(ks_row, False, False, 0)

        box.pack_start(shield_frame, False, False, 0)

        # Live Leak Audit
        audit_frame = Gtk.Frame(label="Live Leak Audit (IPv4 + IPv6 + DNS)")
        agrid = Gtk.Grid(column_spacing=12, row_spacing=6)
        agrid.set_border_width(10)
        audit_frame.add(agrid)

        self._audit_labels: dict[str, Gtk.Label] = {}
        for idx, (key, title) in enumerate(
            [
                ("ipv4", "Public IPv4:"),
                ("ipv6", "IPv6 Leak Check:"),
                ("dns", "DNS Leak Check:"),
            ]
        ):
            k_lbl = Gtk.Label()
            k_lbl.set_markup(f"<b>{title}</b>")
            k_lbl.set_xalign(0)
            v_lbl = Gtk.Label(label="Click 'Run Leak Audit' to test")
            v_lbl.set_xalign(0)
            v_lbl.set_hexpand(True)
            v_lbl.set_selectable(True)
            agrid.attach(k_lbl, 0, idx, 1, 1)
            agrid.attach(v_lbl, 1, idx, 1, 1)
            self._audit_labels[key] = v_lbl

        self.btn_leak_audit = Gtk.Button(label="Run Leak Audit")
        self.btn_leak_audit.get_style_context().add_class("suggested-action")
        self.btn_leak_audit.connect("clicked", self._on_run_leak_audit_clicked)
        agrid.attach(self.btn_leak_audit, 0, 3, 2, 1)

        box.pack_start(audit_frame, False, False, 0)

        # No-Logs Provider Importer (Proton VPN Free / Custom .ovpn)
        imp_frame = Gtk.Frame(label="Import Audited No-Logs Servers (Proton VPN Free / Custom .ovpn)")
        ibox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        ibox.set_border_width(10)
        imp_frame.add(ibox)

        note = Gtk.Label()
        note.set_xalign(0)
        note.set_line_wrap(True)
        note.set_markup(
            "<small>VPNGate relays are volunteer servers (2-week logs, best for geo-switching). "
            "For true strict no-logs privacy at $0, download free OpenVPN configs from "
            "<b>account.protonvpn.com</b> and import them here:</small>"
        )
        ibox.pack_start(note, False, False, 0)

        cred_grid = Gtk.Grid(column_spacing=8, row_spacing=6)
        self.entry_ovpn_user = Gtk.Entry()
        self.entry_ovpn_user.set_placeholder_text("OpenVPN Username (optional, e.g. Proton)")
        self.entry_ovpn_user.set_hexpand(True)
        self.entry_ovpn_pass = Gtk.Entry()
        self.entry_ovpn_pass.set_placeholder_text("OpenVPN Password (saved mode 0600)")
        self.entry_ovpn_pass.set_visibility(False)
        self.entry_ovpn_pass.set_hexpand(True)

        cred_grid.attach(self.entry_ovpn_user, 0, 0, 1, 1)
        cred_grid.attach(self.entry_ovpn_pass, 1, 0, 1, 1)
        ibox.pack_start(cred_grid, False, False, 0)

        imp_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.btn_import_ovpn = Gtk.Button(label="Import .ovpn File(s)...")
        self.btn_import_ovpn.connect("clicked", self._on_import_ovpn_clicked)
        self.lbl_import_result = Gtk.Label(label="")
        self.lbl_import_result.set_xalign(0)
        imp_row.pack_start(self.btn_import_ovpn, False, False, 0)
        imp_row.pack_start(self.lbl_import_result, True, True, 0)
        ibox.pack_start(imp_row, False, False, 0)

        box.pack_start(imp_frame, False, False, 0)
        return scroll

    # ------------------------------------------------------------------
    # Tor over VPN Status & Launch Handlers (integrated in Tab 1)
    # ------------------------------------------------------------------
    def _update_route_label(self) -> bool:
        if not hasattr(self, "lbl_route"):
            return False
        if self._vpn_connected:
            cc = GLib.markup_escape_text(self._vpn_country or "VPN")
            if self._tor_launched_over_vpn:
                self.lbl_route.set_markup(
                    f"<b>Route:</b> <span foreground='#2ec27e'><b>You → VPN [{cc}] → Tor (3-Hop) → Internet</b></span>"
                )
            else:
                self.lbl_route.set_markup(
                    f"<b>Route:</b> <span foreground='#2ec27e'><b>You → VPN [{cc}] → Internet</b></span> "
                    "<small>(use Layer 2 below to add Tor over VPN)</small>"
                )
        else:
            self.lbl_route.set_markup(
                "<b>Route:</b> <span foreground='#77767b'>Direct (No VPN)</span>"
            )
        return False

    def _refresh_tor_status_ui(self) -> bool:
        exe, label = find_tor_browser()
        installed = bool(exe)
        tor_over_vpn = self.chk_tor_over_vpn.get_active()
        self.btn_tor_action.set_label(
            format_tor_action_label(installed, tor_over_vpn, self._vpn_connected)
        )
        if installed:
            esc_label = GLib.markup_escape_text(label)
            if tor_over_vpn:
                if self._vpn_connected:
                    cc = GLib.markup_escape_text(self._vpn_country or "VPN")
                    self.lbl_tor_status.set_markup(
                        f"<b>Tor Browser:</b> <span foreground='#10b981'><b>Ready</b></span> ({esc_label}) — "
                        f"<span foreground='#2ec27e'><b>Layer 1 VPN [{cc}] active; Tor will route over VPN</b></span>"
                    )
                else:
                    self.lbl_tor_status.set_markup(
                        f"<b>Tor Browser:</b> <span foreground='#10b981'><b>Ready</b></span> ({esc_label}) — "
                        "<span foreground='#e5a50a'>Layer 1 VPN disconnected (will connect selected country first)</span>"
                    )
            else:
                self.lbl_tor_status.set_markup(
                    f"<b>Tor Browser:</b> <span foreground='#10b981'><b>Ready</b></span> ({esc_label}) — "
                    "<span foreground='#77767b'>Direct mode (without VPN layer)</span>"
                )
        else:
            self.lbl_tor_status.set_markup(
                "<b>Tor Browser:</b> <span foreground='#77767b'>Not installed yet — click below to download official release</span>"
            )
        return False

    def _on_tor_action_clicked(self, _btn: Gtk.Button) -> None:
        if self._busy:
            return
        tor_over_vpn = self.chk_tor_over_vpn.get_active()
        selected_country = self.combo_country.get_active_id()
        source = self.combo_source.get_active_id() or "all"
        srv_choice = self.combo_server.get_active_id() or "auto"
        server_index = None if srv_choice == "auto" else int(srv_choice)
        block_ipv6 = self.chk_block_ipv6.get_active()
        enable_ks = self.chk_killswitch.get_active()

        if tor_over_vpn and not self._vpn_connected and not selected_country:
            msg = "Please select a VPN country in Layer 1 before launching Tor over VPN."
            self._append_log(msg)
            self.lbl_tor_status.set_markup(
                f"<span foreground='#e01b24'>{GLib.markup_escape_text(msg)}</span>"
            )
            return

        self._set_busy(
            True,
            (
                "<b>Status:</b> <span foreground='#e5a50a'><b>PREPARING VPN → TOR...</b></span>"
                if (tor_over_vpn and not self._vpn_connected)
                else None
            ),
        )

        def set_status(text: str, color: str = "#38bdf8") -> None:
            GLib.idle_add(
                self.lbl_tor_status.set_markup,
                f"<span foreground='{color}'>{GLib.markup_escape_text(text)}</span>",
            )

        def worker() -> None:
            vpn_just_connected = False
            had_error = False
            try:
                exe, _ = find_tor_browser()
                if not exe:
                    set_status("Downloading official Tor Browser from torproject.org...")
                    ok_inst, msg_inst = install_tor_browser(
                        on_progress=lambda m: (self._append_log(m), set_status(m))
                    )
                    self._append_log(msg_inst)
                    if not ok_inst:
                        had_error = True
                        set_status(msg_inst, "#e01b24")
                        return

                if tor_over_vpn:
                    state = self.manager.load_state()
                    if not state.connected:
                        if not selected_country:
                            err = "No VPN country selected — aborting Tor launch to prevent non-VPN traffic."
                            had_error = True
                            self._append_log(err)
                            set_status(err, "#e01b24")
                            return
                        set_status(
                            f"Layer 1: Connecting PokoNet VPN ({selected_country}) before Tor..."
                        )
                        ok_vpn, msg_vpn, _ = self.manager.connect_country(
                            country_query=selected_country,
                            source=source,
                            use_pkexec=True,
                            max_retries=3,
                            server_index=server_index,
                            block_ipv6=block_ipv6,
                            enable_killswitch=enable_ks,
                            on_log=self._append_log,
                        )
                        self._append_log(msg_vpn)
                        if not ok_vpn:
                            had_error = True
                            set_status(
                                f"VPN failed — Tor not launched: {msg_vpn}", "#e01b24"
                            )
                            return
                        vpn_just_connected = True
                        set_status(
                            "Layer 1 VPN connected — waiting for tunnel before launching Tor..."
                        )
                        time.sleep(1.0)

                set_status("Layer 2: Launching Tor Browser...")
                ok_launch, msg_launch = launch_tor_browser()
                self._append_log(msg_launch)
                if not ok_launch:
                    had_error = True
                    set_status(msg_launch, "#e01b24")
                elif tor_over_vpn:
                    self._tor_launched_over_vpn = True
                    set_status(f"{msg_launch} (Tor over VPN active)", "#10b981")
                else:
                    set_status(msg_launch, "#10b981")
            finally:
                def done() -> bool:
                    self._set_busy(False)
                    if vpn_just_connected:
                        self._refresh_all_async(include_ping=True)
                    elif not had_error:
                        self._update_route_label()
                        self._refresh_tor_status_ui()
                    else:
                        exe_now, _ = find_tor_browser()
                        self.btn_tor_action.set_label(
                            format_tor_action_label(
                                bool(exe_now),
                                self.chk_tor_over_vpn.get_active(),
                                self._vpn_connected,
                            )
                        )
                        self._update_route_label()
                    return False

                GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True).start()

    def _on_disable_killswitch_clicked(self, _btn: Gtk.Button) -> None:
        def worker() -> None:
            ok, msg = self.manager.set_killswitch(False, use_pkexec=True)
            self._append_log(f"Kill Switch: {msg}")
            GLib.idle_add(self._update_ks_label, False)

        threading.Thread(target=worker, daemon=True).start()

    def _update_ks_label(self, active: bool) -> bool:
        if active:
            self.lbl_ks_status.set_markup(
                "<b>Kill Switch:</b> <span foreground='#2ec27e'><b>ACTIVE (Non-VPN Traffic Blocked)</b></span>"
            )
        else:
            self.lbl_ks_status.set_markup(
                "<b>Kill Switch:</b> <span foreground='#77767b'>Inactive</span>"
            )
        if hasattr(self, "firewall_tab"):
            self.firewall_tab.update_killswitch_status(active)
        return False

    def _on_run_leak_audit_clicked(self, _btn: Gtk.Button) -> None:
        self.btn_leak_audit.set_sensitive(False)
        self._audit_labels["ipv4"].set_text("Checking...")
        self._audit_labels["ipv6"].set_text("Testing IPv6 leak...")
        self._audit_labels["dns"].set_text("Checking DNS...")

        def worker() -> None:
            state = self.manager.load_state()
            audit = run_leak_audit(vpn_connected=state.connected)
            ks_active = self.manager.is_killswitch_active()

            def update() -> bool:
                self._audit_labels["ipv4"].set_text(audit.ipv4_country)
                if audit.ipv6_leaked and audit.vpn_connected:
                    self._audit_labels["ipv6"].set_markup(
                        f"<span foreground='#e01b24'><b>LEAK DETECTED:</b> {GLib.markup_escape_text(audit.ipv6_ip)}</span>"
                    )
                elif audit.ipv6_leaked:
                    self._audit_labels["ipv6"].set_text(
                        f"VPN disconnected (Normal IPv6 active: {audit.ipv6_ip})"
                    )
                else:
                    note = " (Blocked in kernel)" if audit.ipv6_disabled_in_kernel else ""
                    self._audit_labels["ipv6"].set_markup(
                        f"<span foreground='#2ec27e'><b>PASS:</b> No IPv6 leak{note}</span>"
                    )

                dns_str = ", ".join(audit.dns_servers) if audit.dns_servers else "None"
                if audit.vpn_connected and audit.vpn_dns_active:
                    self._audit_labels["dns"].set_markup(
                        f"<span foreground='#2ec27e'><b>PASS:</b> Routed via VPN ({GLib.markup_escape_text(dns_str)})</span>"
                    )
                elif audit.vpn_connected:
                    self._audit_labels["dns"].set_markup(
                        f"<span foreground='#e5a50a'><b>WARN:</b> Non-VPN DNS visible ({GLib.markup_escape_text(dns_str)})</span>"
                    )
                else:
                    self._audit_labels["dns"].set_text(f"VPN disconnected ({dns_str})")

                self._update_ks_label(ks_active)
                if hasattr(self, "firewall_tab"):
                    self.firewall_tab.update_network_context(
                        active_iface=net.interface,
                        local_subnet=net.subnet,
                        vpn_iface=net.vpn_interface,
                    )
                self.btn_leak_audit.set_sensitive(True)
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _on_import_ovpn_clicked(self, _btn: Gtk.Button) -> None:
        dialog = Gtk.FileChooserDialog(
            title="Select Proton VPN or Custom .ovpn Files",
            parent=self,
            action=Gtk.FileChooserAction.OPEN,
        )
        dialog.add_buttons(
            Gtk.STOCK_CANCEL,
            Gtk.ResponseType.CANCEL,
            Gtk.STOCK_OPEN,
            Gtk.ResponseType.OK,
        )
        dialog.set_select_multiple(True)
        filt = Gtk.FileFilter()
        filt.set_name("OpenVPN Configs (*.ovpn)")
        filt.add_pattern("*.ovpn")
        dialog.add_filter(filt)

        resp = dialog.run()
        files = dialog.get_filenames() if resp == Gtk.ResponseType.OK else []
        dialog.destroy()

        if not files:
            return

        user = self.entry_ovpn_user.get_text().strip() or None
        pwd = self.entry_ovpn_pass.get_text().strip() or None
        count, dest = self.manager.import_ovpn_files(files, username=user, password=pwd)
        self.lbl_import_result.set_markup(
            f"<span foreground='#2ec27e'>Imported {count} config(s) into {GLib.markup_escape_text(str(dest))}</span>"
        )
        self._load_countries_async(force_refresh=False)

    # ------------------------------------------------------------------
    # Tab 3: Network Details
    # ------------------------------------------------------------------
    def _build_network_tab(self) -> Gtk.Widget:
        outer_scroll = Gtk.ScrolledWindow()
        outer_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_border_width(8)
        outer_scroll.add(box)

        # Interface & Routing Frame
        iface_frame = Gtk.Frame(label="Interface, Routing & DNS")
        igrid = Gtk.Grid(column_spacing=14, row_spacing=8)
        igrid.set_border_width(10)
        iface_frame.add(igrid)

        self._net_labels: dict[str, Gtk.Label] = {}
        rows = [
            ("interface", "Primary Interface:"),
            ("wifi", "Wi-Fi Network:"),
            ("local_ip", "Local IP & Subnet:"),
            ("gateway", "Router Gateway:"),
            ("mac", "MAC Address:"),
            ("vpn_tunnel", "VPN Tunnel:"),
            ("dns", "Active DNS Servers:"),
        ]
        for idx, (key, title) in enumerate(rows):
            k_lbl = Gtk.Label()
            k_lbl.set_markup(f"<b>{title}</b>")
            k_lbl.set_xalign(0)
            v_lbl = Gtk.Label(label="Loading...")
            v_lbl.set_xalign(0)
            v_lbl.set_hexpand(True)
            v_lbl.set_selectable(True)
            igrid.attach(k_lbl, 0, idx, 1, 1)
            igrid.attach(v_lbl, 1, idx, 1, 1)
            self._net_labels[key] = v_lbl

        box.pack_start(iface_frame, False, False, 0)

        # Latency & Live Throughput Frame
        perf_frame = Gtk.Frame(label="Latency, Jitter & Live Traffic")
        pgrid = Gtk.Grid(column_spacing=14, row_spacing=8)
        pgrid.set_border_width(10)
        perf_frame.add(pgrid)

        perf_rows = [
            ("inet_ping", "Internet Ping (1.1.1.1):"),
            ("inet_detail", "Min / Avg / Max / Jitter:"),
            ("gw_ping", "Router Gateway Ping:"),
            ("live_speed", "Live Speed (Down / Up):"),
            ("total_traffic", "Total Interface Traffic:"),
            ("speedtest", "Internet Speedtest:"),
        ]
        for idx, (key, title) in enumerate(perf_rows):
            k_lbl = Gtk.Label()
            k_lbl.set_markup(f"<b>{title}</b>")
            k_lbl.set_xalign(0)
            v_lbl = Gtk.Label(label="Measuring...")
            v_lbl.set_xalign(0)
            v_lbl.set_hexpand(True)
            v_lbl.set_selectable(True)
            pgrid.attach(k_lbl, 0, idx, 1, 1)
            pgrid.attach(v_lbl, 1, idx, 1, 1)
            self._net_labels[key] = v_lbl

        box.pack_start(perf_frame, False, False, 0)

        # Action Buttons
        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.btn_speedtest = Gtk.Button(label="Run Speedtest")
        self.btn_speedtest.get_style_context().add_class("suggested-action")
        self.btn_speedtest.connect("clicked", self._on_speedtest_clicked)

        self.btn_ping_test = Gtk.Button(label="Run Ping Test")
        self.btn_ping_test.connect("clicked", self._on_ping_test_clicked)

        self.btn_net_refresh = Gtk.Button(label="Refresh Info")
        self.btn_net_refresh.connect(
            "clicked", lambda _b: self._refresh_all_async(include_ping=True)
        )

        btn_row.pack_start(self.btn_speedtest, False, False, 0)
        btn_row.pack_start(self.btn_ping_test, False, False, 0)
        btn_row.pack_start(self.btn_net_refresh, False, False, 0)
        box.pack_start(btn_row, False, False, 0)

        self._net_labels["speedtest"].set_text("Click 'Run Speedtest' to test Download & Upload")

        # Wi-Fi Channel & Signal Analyzer Frame
        wifi_frame = Gtk.Frame(label="Wi-Fi Signal & Nearby Channel Analyzer")
        wbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        wbox.set_border_width(8)
        wifi_frame.add(wbox)

        whdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.lbl_wifi_summary = Gtk.Label(label="Scanning nearby Wi-Fi channels...")
        self.lbl_wifi_summary.set_xalign(0)
        btn_wifi = Gtk.Button(label="Scan Wi-Fi")
        btn_wifi.connect("clicked", lambda _b: self._refresh_wifi_async())
        whdr.pack_start(self.lbl_wifi_summary, True, True, 0)
        whdr.pack_end(btn_wifi, False, False, 0)
        wbox.pack_start(whdr, False, False, 0)

        self.wifi_store = Gtk.ListStore(str, str, str, str, str, int, str)
        self.wifi_tree = Gtk.TreeView(model=self.wifi_store)
        for title, cid in (
            ("Active", 0),
            ("SSID", 1),
            ("Ch", 2),
            ("Band", 3),
            ("Max Rate", 4),
            ("Signal %", 5),
            ("Security", 6),
        ):
            col = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=cid)
            col.set_sort_column_id(cid)
            col.set_resizable(True)
            self.wifi_tree.append_column(col)

        wscroll = Gtk.ScrolledWindow()
        wscroll.set_min_content_height(130)
        wscroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        wscroll.add(self.wifi_tree)
        wbox.pack_start(wscroll, True, True, 0)
        box.pack_start(wifi_frame, False, False, 0)

        # Open Listening Ports Audit Frame
        ports_frame = Gtk.Frame(label="Open Listening Ports & Local Security Audit")
        pbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        pbox.set_border_width(8)
        ports_frame.add(pbox)

        phdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.lbl_ports_summary = Gtk.Label(label="Scanning listening ports...")
        self.lbl_ports_summary.set_xalign(0)
        btn_ports = Gtk.Button(label="Scan Ports")
        btn_ports.connect("clicked", lambda _b: self._refresh_ports_async())
        phdr.pack_start(self.lbl_ports_summary, True, True, 0)
        phdr.pack_end(btn_ports, False, False, 0)
        pbox.pack_start(phdr, False, False, 0)

        self.ports_store = Gtk.ListStore(str, str, str, str, str)
        self.ports_tree = Gtk.TreeView(model=self.ports_store)
        for title, cid in (
            ("Exposure", 0),
            ("Proto", 1),
            ("Port", 2),
            ("Bind IP", 3),
            ("Process", 4),
        ):
            col = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=cid)
            col.set_sort_column_id(cid)
            col.set_resizable(True)
            self.ports_tree.append_column(col)

        pscroll = Gtk.ScrolledWindow()
        pscroll.set_min_content_height(130)
        pscroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        pscroll.add(self.ports_tree)
        pbox.pack_start(pscroll, True, True, 0)
        box.pack_start(ports_frame, False, False, 0)

        return outer_scroll

    def _refresh_wifi_async(self) -> None:
        def worker() -> None:
            nets = scan_wifi_channels()

            def update() -> bool:
                self.wifi_store.clear()
                for n in nets:
                    self.wifi_store.append(
                        [
                            "●" if n.in_use else "",
                            n.ssid,
                            n.channel,
                            n.band,
                            n.rate,
                            n.signal,
                            n.security,
                        ]
                    )
                self.lbl_wifi_summary.set_text(f"{len(nets)} Wi-Fi network(s) detected nearby")
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _refresh_ports_async(self) -> None:
        def worker() -> None:
            ports = get_listening_ports()

            def update() -> bool:
                self.ports_store.clear()
                exposed = sum(1 for p in ports if p.exposure == "Exposed to LAN")
                for p in ports:
                    self.ports_store.append(
                        [p.exposure, p.protocol, p.port, p.bind_address, p.process]
                    )
                self.lbl_ports_summary.set_markup(
                    f"<b>{len(ports)} listening port(s)</b> — "
                    f"<span foreground='#e5a50a'>{exposed} exposed to LAN</span>, "
                    f"<span foreground='#10b981'>{len(ports) - exposed} local-only</span>"
                )
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _on_speedtest_clicked(self, _btn: Gtk.Button) -> None:
        self.btn_speedtest.set_sensitive(False)
        self._net_labels["speedtest"].set_text("Starting speedtest...")

        def on_prog(msg: str) -> None:
            GLib.idle_add(self._net_labels["speedtest"].set_text, msg)

        def worker() -> None:
            res = run_speedtest(on_progress=on_prog)

            def finish() -> bool:
                if res.error and res.download_mbps == 0 and res.upload_mbps == 0:
                    self._net_labels["speedtest"].set_markup(
                        f"<span foreground='#e01b24'>{GLib.markup_escape_text(res.error)}</span>"
                    )
                else:
                    self._net_labels["speedtest"].set_markup(
                        f"<span foreground='#10b981'><b>↓ {res.download_mbps:.2f} Mbps   ↑ {res.upload_mbps:.2f} Mbps</b></span>"
                        f"   (Ping: {GLib.markup_escape_text(res.ping.format_short())})"
                    )
                self.btn_speedtest.set_sensitive(True)
                return False

            GLib.idle_add(finish)

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------
    # Tab 3: LAN Devices
    # ------------------------------------------------------------------
    def _build_devices_tab(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_border_width(6)

        top_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.lbl_dev_summary = Gtk.Label()
        self.lbl_dev_summary.set_xalign(0)
        self.lbl_dev_summary.set_markup("<b>Devices on your network:</b> Scanning...")
        top_bar.pack_start(self.lbl_dev_summary, True, True, 0)

        self.dev_spinner = Gtk.Spinner()
        top_bar.pack_end(self.dev_spinner, False, False, 4)
        box.pack_start(top_bar, False, False, 0)

        controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.btn_dev_quick = Gtk.Button(label="Quick Refresh")
        self.btn_dev_quick.connect("clicked", lambda _b: self._scan_devices_async(False))

        self.btn_dev_deep = Gtk.Button(label="Deep Scan Network")
        self.btn_dev_deep.get_style_context().add_class("suggested-action")
        self.btn_dev_deep.connect("clicked", lambda _b: self._scan_devices_async(True))

        self.chk_virtual = Gtk.CheckButton(label="Include Docker / virtual interfaces")
        self.chk_virtual.connect("toggled", lambda _c: self._scan_devices_async(False))

        controls.pack_start(self.btn_dev_quick, False, False, 0)
        controls.pack_start(self.btn_dev_deep, False, False, 0)
        controls.pack_end(self.chk_virtual, False, False, 0)
        box.pack_start(controls, False, False, 0)

        # TreeView for devices with Intruder Detection (Trust + Brand/Vendor + Nickname)
        self.dev_store = Gtk.ListStore(str, str, str, str, str, str, str, str)
        self.dev_tree = Gtk.TreeView(model=self.dev_store)
        columns = [
            ("Trust", 0),
            ("IP Address", 1),
            ("Nickname / Role", 2),
            ("Brand / Vendor", 3),
            ("Hostname", 4),
            ("MAC Address", 5),
            ("State", 6),
            ("Interface", 7),
        ]
        for title, col_id in columns:
            renderer = Gtk.CellRendererText()
            col = Gtk.TreeViewColumn(title, renderer, text=col_id)
            col.set_sort_column_id(col_id)
            col.set_resizable(True)
            self.dev_tree.append_column(col)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroll.add(self.dev_tree)
        box.pack_start(scroll, True, True, 0)

        # Trust / Rename bar
        trust_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.entry_dev_name = Gtk.Entry()
        self.entry_dev_name.set_placeholder_text("Nickname for selected device (e.g. My Phone, Router)")
        self.entry_dev_name.set_hexpand(True)

        btn_trust = Gtk.Button(label="Trust Selected")
        btn_trust.get_style_context().add_class("suggested-action")
        btn_trust.connect("clicked", lambda _b: self._set_selected_device_trust(True))

        btn_untrust = Gtk.Button(label="Mark Unknown")
        btn_untrust.connect("clicked", lambda _b: self._set_selected_device_trust(False))

        trust_bar.pack_start(self.entry_dev_name, True, True, 0)
        trust_bar.pack_start(btn_trust, False, False, 0)
        trust_bar.pack_start(btn_untrust, False, False, 0)
        box.pack_start(trust_bar, False, False, 0)

        return box

    # ------------------------------------------------------------------
    # Tab 5: Site History & Active App Connections
    # ------------------------------------------------------------------
    def _build_activity_tab(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_border_width(6)

        # Controls bar: All-Devices LAN DNS + This PC Tracker
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_lan_dns = Gtk.Button(label="Start LAN DNS (All Devices)")
        self.btn_lan_dns.get_style_context().add_class("suggested-action")
        self.btn_lan_dns.connect("clicked", self._on_toggle_lan_dns)

        self.btn_toggle_track = Gtk.Button(label="Track This PC Only")
        self.btn_toggle_track.connect("clicked", self._on_toggle_dns_tracking)

        btn_clear = Gtk.Button(label="Clear History")
        btn_clear.connect("clicked", self._on_clear_history_clicked)

        top.pack_start(self.btn_lan_dns, False, False, 0)
        top.pack_start(self.btn_toggle_track, False, False, 0)
        top.pack_end(btn_clear, False, False, 0)
        box.pack_start(top, False, False, 0)

        self.lbl_track_status = Gtk.Label()
        self.lbl_track_status.set_xalign(0)
        self.lbl_track_status.set_line_wrap(True)
        self.lbl_track_status.set_markup(
            "<small>Start <b>LAN DNS (All Devices)</b> and set your router's Primary DNS to this PC's IP "
            "(and Secondary DNS to <b>1.1.1.1</b> so phones &amp; smart-home never break).</small>"
        )
        box.pack_start(self.lbl_track_status, False, False, 0)

        self.chk_adblock = Gtk.CheckButton(
            label="Ad & Tracker Blocker (Network-Wide via LAN DNS)"
        )
        self.chk_adblock.set_active(self.blocklist.adblock_enabled)
        self.chk_adblock.connect("toggled", self._on_adblock_toggled)
        box.pack_start(self.chk_adblock, False, False, 0)

        # Filter bar: Device selector + Domain search
        fbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.combo_hist_device = Gtk.ComboBoxText()
        self.combo_hist_device.append("all", "All Devices")
        self.combo_hist_device.append("pc", "This PC Only")
        self.combo_hist_device.set_active_id("all")
        self.combo_hist_device.connect("changed", lambda _c: self._refresh_history_table())

        self.entry_hist_search = Gtk.SearchEntry()
        self.entry_hist_search.set_placeholder_text("Filter domains or device IP (e.g. youtube, 192.168.2.)...")
        self.entry_hist_search.set_hexpand(True)
        self.entry_hist_search.connect("search-changed", lambda _e: self._refresh_history_table())

        fbar.pack_start(self.combo_hist_device, False, False, 0)
        fbar.pack_start(self.entry_hist_search, True, True, 0)
        box.pack_start(fbar, False, False, 0)

        # Domain History TreeView (Status + Device + Domain + Hits + Last Seen + First Seen)
        self.hist_store = Gtk.ListStore(str, str, str, int, str, str)
        self.hist_tree = Gtk.TreeView(model=self.hist_store)
        for title, col_id in (
            ("Status", 0),
            ("Device", 1),
            ("Website / Domain", 2),
            ("Hits", 3),
            ("Last Seen", 4),
            ("First Seen", 5),
        ):
            renderer = Gtk.CellRendererText()
            col = Gtk.TreeViewColumn(title, renderer, text=col_id)
            col.set_sort_column_id(col_id)
            col.set_resizable(True)
            self.hist_tree.append_column(col)

        h_scroll = Gtk.ScrolledWindow()
        h_scroll.set_min_content_height(180)
        h_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        h_scroll.add(self.hist_tree)
        box.pack_start(h_scroll, True, True, 0)

        # Custom Domain Blocking Bar
        blk_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.entry_block_domain = Gtk.Entry()
        self.entry_block_domain.set_placeholder_text("Domain to block/unblock (or select row above)...")
        self.entry_block_domain.set_hexpand(True)

        btn_block = Gtk.Button(label="Block Domain")
        btn_block.get_style_context().add_class("destructive-action")
        btn_block.connect("clicked", lambda _b: self._on_block_unblock_domain(True))

        btn_unblock = Gtk.Button(label="Unblock")
        btn_unblock.connect("clicked", lambda _b: self._on_block_unblock_domain(False))

        blk_bar.pack_start(self.entry_block_domain, True, True, 0)
        blk_bar.pack_start(btn_block, False, False, 0)
        blk_bar.pack_start(btn_unblock, False, False, 0)
        box.pack_start(blk_bar, False, False, 0)

        # Visible Blocked Domains List (easy 1-click unblock)
        blk_frame = Gtk.Frame(label="Blocked Domains (This PC + All LAN Devices)")
        bf_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        bf_box.set_border_width(6)
        blk_frame.add(bf_box)

        bf_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.lbl_blocked_count = Gtk.Label(label="0 custom blocked domain(s)")
        self.lbl_blocked_count.set_xalign(0)
        btn_unblock_sel = Gtk.Button(label="Unblock Selected")
        btn_unblock_sel.connect("clicked", self._on_unblock_selected_from_list)
        bf_hdr.pack_start(self.lbl_blocked_count, True, True, 0)
        bf_hdr.pack_end(btn_unblock_sel, False, False, 0)
        bf_box.pack_start(bf_hdr, False, False, 0)

        self.blocked_store = Gtk.ListStore(str)
        self.blocked_tree = Gtk.TreeView(model=self.blocked_store)
        bcol = Gtk.TreeViewColumn("Blocked Domain", Gtk.CellRendererText(), text=0)
        bcol.set_sort_column_id(0)
        self.blocked_tree.append_column(bcol)

        b_scroll = Gtk.ScrolledWindow()
        b_scroll.set_min_content_height(75)
        b_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        b_scroll.add(self.blocked_tree)
        bf_box.pack_start(b_scroll, True, True, 0)
        box.pack_start(blk_frame, False, False, 0)

        # Active App Connections section
        app_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        lbl_apps = Gtk.Label()
        lbl_apps.set_markup("<b>Active App Connections on This PC</b>")
        lbl_apps.set_xalign(0)
        btn_apps_refresh = Gtk.Button(label="Refresh Apps")
        btn_apps_refresh.connect("clicked", lambda _b: self._refresh_apps_async())
        app_hdr.pack_start(lbl_apps, True, True, 0)
        app_hdr.pack_end(btn_apps_refresh, False, False, 0)
        box.pack_start(app_hdr, False, False, 0)

        self.app_store = Gtk.ListStore(str, str, str, str, str)
        self.app_tree = Gtk.TreeView(model=self.app_store)
        for title, col_id in (
            ("App / Process", 0),
            ("PID", 1),
            ("Proto", 2),
            ("Remote IP", 3),
            ("Port", 4),
        ):
            renderer = Gtk.CellRendererText()
            col = Gtk.TreeViewColumn(title, renderer, text=col_id)
            col.set_sort_column_id(col_id)
            col.set_resizable(True)
            self.app_tree.append_column(col)

        a_scroll = Gtk.ScrolledWindow()
        a_scroll.set_min_content_height(130)
        a_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        a_scroll.add(self.app_tree)
        box.pack_start(a_scroll, False, True, 0)

        return box

    def _on_window_destroy(self, *_args) -> None:
        self._stop_dns_tracking()

    def _on_adblock_toggled(self, chk: Gtk.CheckButton) -> None:
        enabled = chk.get_active()
        self.blocklist.set_adblock(enabled)
        state_txt = "ENABLED (ads & trackers blocked for LAN DNS clients)" if enabled else "disabled"
        self._append_log(f"Ad & Tracker Blocker {state_txt}.")
        self._refresh_history_table()

    def _refresh_blocked_list(self) -> None:
        if not hasattr(self, "blocked_store"):
            return
        self.blocklist.load()
        domains = sorted(self.blocklist.custom_blocked)
        self.blocked_store.clear()
        for dom in domains:
            self.blocked_store.append([dom])
        self.lbl_blocked_count.set_text(f"{len(domains)} custom blocked domain(s)")

    def _on_unblock_selected_from_list(self, _btn: Gtk.Button) -> None:
        sel = self.blocked_tree.get_selection()
        model, it = sel.get_selected()
        if not it:
            return
        dom = model[it][0]
        if not dom:
            return
        cleaned = self.blocklist.unblock_domain(dom)
        ok, msg = self.manager.sync_hosts_blocklist()
        self._append_log(f"Unblocked {cleaned} ({msg})")
        self._refresh_blocked_list()
        self._refresh_history_table()

    def _on_block_unblock_domain(self, block: bool) -> None:
        dom = self.entry_block_domain.get_text().strip()
        if not dom:
            sel = self.hist_tree.get_selection()
            model, it = sel.get_selected()
            if it:
                dom = model[it][2]
        if not dom:
            return
        if block:
            cleaned = self.blocklist.block_domain(dom)
            ok, msg = self.manager.sync_hosts_blocklist()
            self._append_log(f"Blocked domain: {cleaned} ({msg})")
        else:
            cleaned = self.blocklist.unblock_domain(dom)
            ok, msg = self.manager.sync_hosts_blocklist()
            self._append_log(f"Unblocked domain: {cleaned} ({msg})")
        self.entry_block_domain.set_text("")
        self._refresh_blocked_list()
        self._refresh_history_table()

    def _refresh_history_table(self) -> bool:
        query = self.entry_hist_search.get_text() if hasattr(self, "entry_hist_search") else ""
        dev_filter = self.combo_hist_device.get_active_id() if hasattr(self, "combo_hist_device") else "all"

        self.lan_history_store.load()
        self.blocklist.load()
        self._refresh_blocked_list()
        rows: list[tuple[str, str, str, int, str, str]] = []

        def _status(domain: str, was_blocked: bool = False) -> str:
            return "BLOCKED" if (was_blocked or self.blocklist.is_blocked(domain)) else "Allowed"

        if dev_filter in ("all", None):
            for v in self.lan_history_store.list_visits(search=query, limit=400):
                label = self._ip_to_label.get(v.client_ip, v.client_ip)
                rows.append((_status(v.domain, v.blocked), label, v.domain, v.hits, v.last_seen, v.first_seen))
            for v in self.history_store.list_visits(search=query, limit=300):
                rows.append((_status(v.domain), "This PC", v.domain, v.hits, v.last_seen, v.first_seen))
        elif dev_filter == "pc" or (self._local_ip and dev_filter == self._local_ip):
            for v in self.history_store.list_visits(search=query, limit=500):
                rows.append((_status(v.domain), "This PC", v.domain, v.hits, v.last_seen, v.first_seen))
            if self._local_ip:
                for v in self.lan_history_store.list_visits(client_ip=self._local_ip, search=query, limit=200):
                    rows.append((_status(v.domain, v.blocked), "This PC", v.domain, v.hits, v.last_seen, v.first_seen))
        else:
            for v in self.lan_history_store.list_visits(client_ip=dev_filter, search=query, limit=500):
                label = self._ip_to_label.get(v.client_ip, v.client_ip)
                rows.append((_status(v.domain, v.blocked), label, v.domain, v.hits, v.last_seen, v.first_seen))

        rows.sort(key=lambda r: r[4], reverse=True)
        self.hist_store.clear()
        for r in rows[:500]:
            self.hist_store.append(list(r))
        return False

    def _poll_lan_history(self) -> bool:
        if self._lan_dns_active:
            self._refresh_history_table()
        return True

    def _on_toggle_lan_dns(self, _btn: Gtk.Button) -> None:
        self.btn_lan_dns.set_sensitive(False)

        def worker() -> None:
            if self._lan_dns_active:
                ok, msg = self.manager.stop_lan_dns()
                new_active = not ok
            else:
                ok, msg, _ip = self.manager.start_lan_dns()
                new_active = ok

            def update() -> bool:
                self._lan_dns_active = new_active
                self.btn_lan_dns.set_label(
                    "Stop All-Device Tracking" if new_active else "Start LAN DNS (All Devices)"
                )
                color = "#2ec27e" if new_active else ("#77767b" if ok else "#e01b24")
                self.lbl_track_status.set_markup(
                    f"<span foreground='{color}'><small>{GLib.markup_escape_text(msg)}</small></span>"
                )
                self.btn_lan_dns.set_sensitive(True)
                # Automatically start/stop This PC tracking alongside LAN DNS
                if new_active and not self._dns_tracking:
                    self._on_toggle_dns_tracking(self.btn_toggle_track)
                elif not new_active and self._dns_tracking:
                    self._on_toggle_dns_tracking(self.btn_toggle_track)
                self._refresh_history_table()
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _on_clear_history_clicked(self, _btn: Gtk.Button) -> None:
        self.history_store.clear()
        self.lan_history_store.clear()
        self._refresh_history_table()

    def _refresh_apps_async(self) -> None:
        def worker() -> None:
            conns = get_active_app_connections()

            def update() -> bool:
                self.app_store.clear()
                for c in conns:
                    self.app_store.append(
                        [c.process, c.pid, c.protocol, c.remote_addr, c.remote_port]
                    )
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _stop_dns_tracking(self) -> None:
        self._dns_tracking = False
        if self._dns_proc is not None:
            try:
                self._dns_proc.terminate()
                self._dns_proc.wait(timeout=2)
            except Exception:
                try:
                    self._dns_proc.kill()
                except Exception:
                    pass
            self._dns_proc = None
        self.history_store.save()

    def _on_toggle_dns_tracking(self, _btn: Gtk.Button) -> None:
        if self._dns_tracking:
            self._stop_dns_tracking()
            self.btn_toggle_track.set_label("Start Live Site Tracking")
            self.lbl_track_status.set_markup("<small>Live tracking stopped. History saved.</small>")
            return

        if not (PASSWORDLESS_HELPER.is_file() and os.access(PASSWORDLESS_HELPER, os.X_OK)):
            self.lbl_track_status.set_markup(
                "<span foreground='#e5a50a'><small>Run 'sudo ./scripts/install-passwordless.sh' once to enable live DNS domain tracking.</small></span>"
            )
            return

        self._dns_tracking = True
        self.btn_toggle_track.set_label("Stop Live Tracking")
        self.lbl_track_status.set_markup(
            "<span foreground='#2ec27e'><small><b>LIVE:</b> Recording website domains queried by this PC...</small></span>"
        )

        def reader_worker() -> None:
            prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            cmd = prefix + [str(PASSWORDLESS_HELPER), "dns-monitor"]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                )
                self._dns_proc = proc
                last_save = time.monotonic()
                assert proc.stdout is not None
                for line in proc.stdout:
                    if not self._dns_tracking:
                        break
                    domain, ip = parse_resolvectl_monitor_line(line)
                    if domain:
                        self.history_store.record(domain, ip=ip)
                        GLib.idle_add(self._refresh_history_table)
                        if time.monotonic() - last_save > 5.0:
                            self.history_store.save()
                            last_save = time.monotonic()
            except Exception as exc:
                GLib.idle_add(
                    self.lbl_track_status.set_markup,
                    f"<span foreground='#e01b24'><small>Tracking error: {GLib.markup_escape_text(str(exc))}</small></span>",
                )
            finally:
                self._dns_tracking = False
                self.history_store.save()
                GLib.idle_add(self.btn_toggle_track.set_label, "Start Live Site Tracking")

        threading.Thread(target=reader_worker, daemon=True).start()

    def _set_selected_device_trust(self, trusted: bool) -> None:
        sel = self.dev_tree.get_selection()
        model, it = sel.get_selected()
        if not it:
            return
        mac = model[it][5]
        if not mac or mac == "-":
            return
        nickname = self.entry_dev_name.get_text().strip() or None
        self.watchlist.set_trusted(mac, trusted=trusted, nickname=nickname)
        self.entry_dev_name.set_text("")
        self._scan_devices_async(active_sweep=False)

    # ------------------------------------------------------------------
    # Helpers & Async Workers
    # ------------------------------------------------------------------
    def _append_log(self, text: str) -> None:
        def _do() -> bool:
            end_iter = self.log_buffer.get_end_iter()
            self.log_buffer.insert(end_iter, text + "\n")
            mark = self.log_buffer.create_mark(
                None, self.log_buffer.get_end_iter(), False
            )
            self.log_view.scroll_to_mark(mark, 0.0, True, 0.0, 1.0)
            return False

        GLib.idle_add(_do)

    def _set_busy(self, busy: bool, status_markup: str | None = None) -> None:
        self._busy = busy
        self.btn_connect.set_sensitive(not busy)
        self.btn_disconnect.set_sensitive(not busy)
        self.btn_refresh.set_sensitive(not busy)
        self.combo_country.set_sensitive(not busy)
        self.combo_server.set_sensitive(not busy)
        self.combo_source.set_sensitive(not busy)
        if hasattr(self, "btn_tor_action"):
            self.btn_tor_action.set_sensitive(not busy)
        if hasattr(self, "chk_tor_over_vpn"):
            self.chk_tor_over_vpn.set_sensitive(not busy)
        if busy:
            self.spinner.start()
        else:
            self.spinner.stop()
        if status_markup:
            self.lbl_status.set_markup(status_markup)

    def _poll_throughput(self) -> bool:
        """Update live download/upload speed every 2 seconds."""
        iface = self._vpn_iface or self._active_iface
        if not iface or iface == "Unknown":
            return True

        now = time.monotonic()
        rx, tx = read_interface_bytes(iface)
        if self._last_sample_time > 0 and now > self._last_sample_time:
            dt = now - self._last_sample_time
            rx_rate = max(0.0, (rx - self._last_rx) / dt)
            tx_rate = max(0.0, (tx - self._last_tx) / dt)
            speed_text = f"↓ {format_bytes(rx_rate)}/s   ↑ {format_bytes(tx_rate)}/s"
            self.lbl_quick_speed.set_text(f"Traffic ({iface}): {speed_text}")
            self._net_labels["live_speed"].set_text(f"{speed_text}  (on {iface})")
            self._net_labels["total_traffic"].set_text(
                f"Received: {format_bytes(rx)}   |   Sent: {format_bytes(tx)}"
            )
        self._last_rx = rx
        self._last_tx = tx
        self._last_sample_time = now
        return True

    def _refresh_all_async(self, include_ping: bool = True) -> None:
        def worker() -> None:
            state = self.manager.load_state()
            ip_info = get_public_ip_info()
            net = get_network_overview(include_ping=include_ping)
            ks_active = self.manager.is_killswitch_active()
            lan_dns_active = self.manager.is_lan_dns_active()

            def update() -> bool:
                self._active_iface = net.interface
                self._local_ip = net.local_ip if net.local_ip != "Unknown" else ""
                self._vpn_iface = net.vpn_interface
                self._last_gateway = net.gateway
                self._lan_dns_active = lan_dns_active
                self.btn_lan_dns.set_label(
                    "Stop All-Device Tracking" if lan_dns_active else "Start LAN DNS (All Devices)"
                )
                if lan_dns_active and not self._dns_tracking:
                    self._on_toggle_dns_tracking(self.btn_toggle_track)
                if lan_dns_active and net.local_ip != "Unknown":
                    self.lbl_track_status.set_markup(
                        f"<span foreground='#2ec27e'><small><b>LIVE TRACKING ACTIVE</b> (This PC + LAN {GLib.markup_escape_text(net.local_ip)}:53) "
                        f"— Router Primary DNS: <b>{GLib.markup_escape_text(net.local_ip)}</b>, Secondary DNS: <b>1.1.1.1</b></small></span>"
                    )
                self._update_ks_label(ks_active)
                if hasattr(self, "firewall_tab"):
                    self.firewall_tab.update_network_context(
                        active_iface=net.interface,
                        local_subnet=net.subnet,
                        vpn_iface=net.vpn_interface,
                    )

                if state.connected and state.server:
                    srv = state.server
                    self._vpn_connected = True
                    self._vpn_country = str(srv.get("country_code") or "")
                    self._vpn_server_label = (
                        f"[{srv.get('country_code')}] {srv.get('hostname')} ({srv.get('ip')})"
                    )
                    self.lbl_status.set_markup(
                        "<b>Status:</b> <span foreground='#2ec27e'><b>CONNECTED</b></span>"
                    )
                    self.lbl_server.set_text(f"Server: {self._vpn_server_label}")
                else:
                    self._vpn_connected = False
                    self._vpn_country = ""
                    self._vpn_server_label = ""
                    self._tor_launched_over_vpn = False
                    self.lbl_status.set_markup(
                        "<b>Status:</b> <span foreground='#77767b'><b>DISCONNECTED</b></span>"
                    )
                    self.lbl_server.set_text("Server: None")
                self._update_route_label()
                self._refresh_tor_status_ui()

                if ip_info:
                    self.lbl_ip.set_text(f"Public IP: {ip_info.format_one_line()}")
                else:
                    self.lbl_ip.set_text("Public IP: Unavailable")

                # Quick summary on Tab 1
                if net.internet_ping:
                    self.lbl_quick_ping.set_text(
                        f"Internet Ping: {net.internet_ping.format_short()}"
                    )
                wifi_part = f" ({net.wifi_ssid} {net.wifi_signal})" if net.wifi_ssid else ""
                self.lbl_quick_lan.set_text(
                    f"Network: {net.interface}{wifi_part}  |  Local IP: {net.local_ip}  |  "
                    f"LAN Devices: {net.lan_device_count}"
                )

                # Detailed fields on Tab 2
                self._net_labels["interface"].set_text(net.interface)
                self._net_labels["wifi"].set_text(
                    f"{net.wifi_ssid} (Signal {net.wifi_signal})"
                    if net.wifi_ssid
                    else "Wired / Non-Wi-Fi"
                )
                self._net_labels["local_ip"].set_text(
                    f"{net.local_ip}" + (f"  (Subnet: {net.subnet})" if net.subnet else "")
                )
                self._net_labels["gateway"].set_text(net.gateway)
                self._net_labels["mac"].set_text(net.mac_address or "N/A")
                self._net_labels["vpn_tunnel"].set_text(
                    f"{net.vpn_interface} ({net.vpn_ip})"
                    if net.vpn_interface
                    else "Inactive"
                )

                dns_str = ", ".join(net.dns_servers) if net.dns_servers else "System default"
                if net.vpn_dns_active:
                    self._net_labels["dns"].set_markup(
                        f"{GLib.markup_escape_text(dns_str)}  "
                        "<span foreground='#2ec27e'><b>[Protected via VPN]</b></span>"
                    )
                else:
                    self._net_labels["dns"].set_text(dns_str)

                if net.internet_ping:
                    p = net.internet_ping
                    self._net_labels["inet_ping"].set_text(p.format_short())
                    if p.reachable and p.min_ms is not None and p.max_ms is not None:
                        self._net_labels["inet_detail"].set_text(
                            f"Min {p.min_ms:.1f} ms  /  Avg {p.avg_ms:.1f} ms  /  "
                            f"Max {p.max_ms:.1f} ms  /  Jitter {p.jitter_ms:.1f} ms  "
                            f"({p.packet_loss_pct:.0f}% loss)"
                        )
                    else:
                        self._net_labels["inet_detail"].set_text("No reply")

                if net.gateway_ping:
                    self._net_labels["gw_ping"].set_text(
                        f"{net.gateway_ping.format_short()} ({net.gateway})"
                    )
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _on_ping_test_clicked(self, _btn: Gtk.Button) -> None:
        self._net_labels["inet_ping"].set_text("Pinging 1.1.1.1...")
        self._net_labels["gw_ping"].set_text("Pinging router...")

        def worker() -> None:
            inet = measure_ping("1.1.1.1", count=4)
            gw = measure_ping(self._last_gateway, count=4) if self._last_gateway else None

            def update() -> bool:
                self.lbl_quick_ping.set_text(f"Internet Ping: {inet.format_short()}")
                self._net_labels["inet_ping"].set_text(inet.format_short())
                if inet.reachable and inet.min_ms is not None and inet.max_ms is not None:
                    self._net_labels["inet_detail"].set_text(
                        f"Min {inet.min_ms:.1f} ms  /  Avg {inet.avg_ms:.1f} ms  /  "
                        f"Max {inet.max_ms:.1f} ms  /  Jitter {inet.jitter_ms:.1f} ms  "
                        f"({inet.packet_loss_pct:.0f}% loss)"
                    )
                else:
                    self._net_labels["inet_detail"].set_text("No reply")
                if gw:
                    self._net_labels["gw_ping"].set_text(
                        f"{gw.format_short()} ({self._last_gateway})"
                    )
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _scan_devices_async(self, active_sweep: bool) -> None:
        include_virtual = self.chk_virtual.get_active()
        self.btn_dev_quick.set_sensitive(False)
        self.btn_dev_deep.set_sensitive(False)
        self.dev_spinner.start()
        if active_sweep:
            self.lbl_dev_summary.set_markup(
                "<b>Deep scanning local subnet...</b> (takes ~2-3 seconds)"
            )

        def worker() -> None:
            devices, iface, subnet = scan_lan_devices(
                active_sweep=active_sweep,
                include_virtual=include_virtual,
                resolve_names=True,
            )

            def update() -> bool:
                self.dev_store.clear()
                self._ip_to_label.clear()
                cur_filter = self.combo_hist_device.get_active_id() or "all"
                self.combo_hist_device.remove_all()
                self.combo_hist_device.append("all", "All Devices")
                self.combo_hist_device.append("pc", "This PC Only")
                unknown_count = 0
                for d in devices:
                    auto_trust = d.role == "This PC"
                    known = self.watchlist.observe(
                        d.mac,
                        ip=d.ip,
                        auto_trust=auto_trust,
                        default_name=d.role if auto_trust else "",
                    )
                    is_trusted = bool(known and known.trusted)
                    if not is_trusted:
                        unknown_count += 1
                    trust_text = "Trusted" if is_trusted else "UNKNOWN / NEW!"
                    nick = (known.nickname if (known and known.nickname) else d.role)
                    dev_label = f"{d.ip} ({nick})" if nick and nick != "Device" else d.ip
                    self._ip_to_label[d.ip] = dev_label
                    self.combo_hist_device.append(d.ip, dev_label)
                    self.dev_store.append(
                        [
                            trust_text,
                            d.ip,
                            nick,
                            d.vendor or "Unknown",
                            d.hostname or "-",
                            d.mac,
                            d.state,
                            d.interface,
                        ]
                    )
                if not self.combo_hist_device.set_active_id(cur_filter):
                    self.combo_hist_device.set_active_id("all")
                self.watchlist.save()
                sub_str = f" — {subnet}" if subnet else ""
                if unknown_count > 0:
                    self.lbl_dev_summary.set_markup(
                        f"<b>Devices:</b> {len(devices)} ({GLib.markup_escape_text(iface + sub_str)})  —  "
                        f"<span foreground='#e01b24'><b>ALERT: {unknown_count} unknown device(s) detected!</b></span>"
                    )
                else:
                    self.lbl_dev_summary.set_markup(
                        f"<b>Devices:</b> {len(devices)} ({GLib.markup_escape_text(iface + sub_str)})  —  "
                        "<span foreground='#2ec27e'><b>All devices trusted</b></span>"
                    )
                self.btn_dev_quick.set_sensitive(True)
                self.btn_dev_deep.set_sensitive(True)
                self.dev_spinner.stop()
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _on_refresh_all_clicked(self, _btn: Gtk.Button) -> None:
        self._refresh_all_async(include_ping=True)
        self._load_countries_async(force_refresh=True)
        self._scan_devices_async(active_sweep=False)
        if hasattr(self, "firewall_tab"):
            self.firewall_tab.refresh_async()

    def _load_countries_async(self, force_refresh: bool) -> None:
        source = self.combo_source.get_active_id() or "all"
        self._append_log(
            f"Loading server list (source={source}, refresh={force_refresh})..."
        )

        def worker() -> None:
            try:
                countries = self.manager.list_countries(
                    source=source, force_refresh=force_refresh
                )
                err = None
            except Exception as exc:
                countries = []
                err = str(exc)

            def update() -> bool:
                self._countries = countries
                self.combo_country.remove_all()
                if err:
                    self._append_log(f"Error loading countries: {err}")
                for c in countries:
                    speed = (
                        f"{c.top_speed_mbps:.1f} Mbps"
                        if c.top_speed_mbps > 0
                        else "custom"
                    )
                    label = (
                        f"[{c.country_code}] {c.country_name} — "
                        f"{c.server_count} servers (top {speed})"
                    )
                    self.combo_country.append(c.country_code, label)
                if countries:
                    self.combo_country.set_active(0)
                else:
                    self.combo_server.remove_all()
                return False

            GLib.idle_add(update)

        threading.Thread(target=worker, daemon=True).start()

    def _on_country_changed(self, _combo: Gtk.ComboBoxText) -> None:
        code = self.combo_country.get_active_id()
        source = self.combo_source.get_active_id() or "all"
        self.combo_server.remove_all()
        self._servers_for_country = []
        if not code:
            return

        self.combo_server.append("auto", "Auto-select fastest server (recommended)")
        try:
            servers = self.manager.filter_servers_by_country(code, source=source)
        except Exception:
            servers = []

        self._servers_for_country = servers
        for idx, srv in enumerate(servers[:25]):
            self.combo_server.append(str(idx), srv.display_label)
        self.combo_server.set_active_id("auto")

    def _on_connect_clicked(self, _btn: Gtk.Button) -> None:
        if self._busy:
            return
        code = self.combo_country.get_active_id()
        if not code:
            self._append_log("Please select a country first.")
            return

        source = self.combo_source.get_active_id() or "all"
        srv_choice = self.combo_server.get_active_id() or "auto"
        server_index = None if srv_choice == "auto" else int(srv_choice)
        block_ipv6 = self.chk_block_ipv6.get_active()
        enable_ks = self.chk_killswitch.get_active()

        self._set_busy(
            True,
            "<b>Status:</b> <span foreground='#e5a50a'><b>CONNECTING...</b></span>",
        )

        def worker() -> None:
            ok, msg, _srv = self.manager.connect_country(
                country_query=code,
                source=source,
                use_pkexec=True,
                max_retries=3,
                server_index=server_index,
                block_ipv6=block_ipv6,
                enable_killswitch=enable_ks,
                on_log=self._append_log,
            )
            self._append_log(msg)
            if ok:
                time.sleep(1.0)

            def finish() -> bool:
                self._set_busy(False)
                self._refresh_all_async(include_ping=True)
                return False

            GLib.idle_add(finish)

        threading.Thread(target=worker, daemon=True).start()

    def _on_disconnect_clicked(self, _btn: Gtk.Button) -> None:
        if self._busy:
            return
        self._set_busy(
            True,
            "<b>Status:</b> <span foreground='#e5a50a'><b>DISCONNECTING...</b></span>",
        )

        def worker() -> None:
            ok, msg = self.manager.disconnect(
                use_pkexec=True, on_log=self._append_log
            )
            self._append_log(msg)
            if ok:
                time.sleep(1.0)

            def finish() -> bool:
                self._set_busy(False)
                self._refresh_all_async(include_ping=True)
                return False

            GLib.idle_add(finish)

        threading.Thread(target=worker, daemon=True).start()


def run_gui() -> int:
    """Start the GTK 3 main loop."""
    GLib.set_prgname("pokonet-gui")
    GLib.set_application_name("PokoNet")
    win = PokoNetWindow()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_gui())
