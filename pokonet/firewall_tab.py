"""GTK 3 Firewall Control Tab (Live UFW via pokonet-helper + Preview-compatible).

Supports:
- Live UFW management via hardened `LiveFirewallController` (async, non-blocking)
- In-memory `PreviewFirewallController` for safe headless/UI testing
- Dead-Man's Switch (auto-revert countdown on risky live firewall changes)
- Pre-change rule snapshots, strict validation, and Kill Switch coexistence status
"""

from __future__ import annotations

import ipaddress
import threading
from typing import Callable, Union

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

from .firewall import (
    FIREWALL_PROFILES,
    PROFILE_BY_ID,
    RULE_TEMPLATES,
    TEMPLATE_BY_ID,
    VALID_ACTIONS,
    VALID_DIRECTIONS,
    VALID_LOGGING_LEVELS,
    VALID_PROTOCOLS,
    FirewallRule,
    FirewallStatus,
    LiveFirewallController,
    PreviewFirewallController,
    build_ufw_rule_args,
    detect_duplicate_or_conflict,
    format_ufw_command,
    validate_default_policies,
    validate_rule,
)
from .netinfo import get_listening_ports

FirewallController = Union[LiveFirewallController, PreviewFirewallController]


class FirewallTab(Gtk.ScrolledWindow):
    """Firewall management tab for PokoNet."""

    def __init__(
        self,
        parent_window: Gtk.Window,
        controller: FirewallController | None = None,
        on_log: Callable[[str], None] | None = None,
        on_open_privacy_tab: Callable[[], None] | None = None,
    ) -> None:
        super().__init__()
        self.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        self._parent_window = parent_window
        self.controller: FirewallController = controller or LiveFirewallController()
        self._on_log = on_log or (lambda _msg: None)
        self._on_open_privacy_tab = on_open_privacy_tab

        self._fw_syncing_ui = False
        self._busy = False
        self._dialog_open = False
        self._killswitch_active = False
        self._active_iface = ""
        self._local_subnet = ""
        self._vpn_iface = ""
        self._current_status = FirewallStatus(
            preview_mode=isinstance(self.controller, PreviewFirewallController),
            helper_ready=isinstance(self.controller, PreviewFirewallController),
        )

        self._build_ui()
        if isinstance(self.controller, PreviewFirewallController):
            self.refresh()
        else:
            self.refresh_async()

    # ------------------------------------------------------------------
    # Public integration hooks called by PokoNetWindow
    # ------------------------------------------------------------------
    def update_killswitch_status(self, active: bool) -> None:
        self._killswitch_active = active
        if not hasattr(self, "lbl_ks_coexist"):
            return
        if active:
            self.lbl_ks_coexist.set_markup(
                "<b>VPN Kill Switch (nftables):</b> "
                "<span foreground='#2ec27e'><b>ACTIVE</b></span> "
                "<small>(independent layer — blocks non-VPN outbound traffic)</small>"
            )
        else:
            self.lbl_ks_coexist.set_markup(
                "<b>VPN Kill Switch (nftables):</b> "
                "<span foreground='#77767b'>Inactive</span> "
                "<small>(managed independently in Privacy tab)</small>"
            )

    def update_network_context(
        self, active_iface: str = "", local_subnet: str = "", vpn_iface: str = ""
    ) -> None:
        self._active_iface = active_iface
        self._local_subnet = local_subnet
        self._vpn_iface = vpn_iface

    def refresh(self) -> None:
        """Synchronously reload firewall status (ideal for preview/tests)."""
        status = self.controller.get_status(killswitch_active=self._killswitch_active)
        self._current_status = status
        self._apply_status_to_ui(status)

    def refresh_async(self) -> None:
        """Asynchronously reload firewall status without blocking the GTK main loop."""
        if self._busy:
            return
        self._set_busy(True)

        def worker() -> None:
            status = self.controller.get_status(
                killswitch_active=self._killswitch_active
            )

            def done() -> bool:
                self._current_status = status
                self._set_busy(False)
                self._apply_status_to_ui(status)
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_border_width(8)
        self.add(box)

        # 1. Mode / Helper Status & Kill Switch Coexistence Banner
        self._banner_frame = Gtk.Frame()
        banner_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        banner_box.set_border_width(8)
        self._banner_frame.add(banner_box)

        self.lbl_mode_banner = Gtk.Label()
        self.lbl_mode_banner.set_xalign(0)
        self.lbl_mode_banner.set_line_wrap(True)
        self.lbl_mode_banner.set_selectable(True)
        banner_box.pack_start(self.lbl_mode_banner, False, False, 0)

        ks_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.lbl_ks_coexist = Gtk.Label()
        self.lbl_ks_coexist.set_xalign(0)
        self.lbl_ks_coexist.set_line_wrap(True)
        ks_row.pack_start(self.lbl_ks_coexist, True, True, 0)

        if self._on_open_privacy_tab is not None:
            btn_ks_tab = Gtk.Button(label="Open Kill Switch (Privacy)")
            btn_ks_tab.connect("clicked", lambda _b: self._on_open_privacy_tab())
            ks_row.pack_end(btn_ks_tab, False, False, 0)
        banner_box.pack_start(ks_row, False, False, 0)

        box.pack_start(self._banner_frame, False, False, 0)

        # 2. Firewall Status & Quick Profiles Frame
        status_frame = Gtk.Frame(label="System Firewall (UFW) — Status & Safe Profiles")
        sbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        sbox.set_border_width(10)
        status_frame.add(sbox)

        top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.lbl_fw_status = Gtk.Label()
        self.lbl_fw_status.set_xalign(0)
        self.lbl_fw_status.set_markup("<b>Status:</b> Checking UFW...")
        top_row.pack_start(self.lbl_fw_status, True, True, 0)

        self.fw_spinner = Gtk.Spinner()
        lbl_sw = Gtk.Label(label="Firewall:")
        self.switch_fw_enabled = Gtk.Switch()
        self.switch_fw_enabled.set_valign(Gtk.Align.CENTER)
        self.switch_fw_enabled.connect("state-set", self._on_enabled_switch_changed)

        top_row.pack_end(self.switch_fw_enabled, False, False, 0)
        top_row.pack_end(lbl_sw, False, False, 0)
        top_row.pack_end(self.fw_spinner, False, False, 4)
        sbox.pack_start(top_row, False, False, 0)

        # Quick Profile row
        prof_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        lbl_prof = Gtk.Label(label="Quick Profile:")
        lbl_prof.set_xalign(0)
        self.combo_profile = Gtk.ComboBoxText()
        self.combo_profile.set_hexpand(True)
        for p in FIREWALL_PROFILES:
            self.combo_profile.append(p.profile_id, p.label)
        self.combo_profile.set_active_id("desktop_safe")
        self.combo_profile.connect("changed", self._on_profile_selection_changed)

        self.btn_apply_profile = Gtk.Button(label="Apply Profile")
        self.btn_apply_profile.get_style_context().add_class("suggested-action")
        self.btn_apply_profile.connect("clicked", self._on_apply_profile_clicked)

        prof_row.pack_start(lbl_prof, False, False, 0)
        prof_row.pack_start(self.combo_profile, True, True, 0)
        prof_row.pack_end(self.btn_apply_profile, False, False, 0)
        sbox.pack_start(prof_row, False, False, 0)

        self.lbl_profile_desc = Gtk.Label()
        self.lbl_profile_desc.set_xalign(0)
        self.lbl_profile_desc.set_line_wrap(True)
        sbox.pack_start(self.lbl_profile_desc, False, False, 0)

        # Safety actions row
        action_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_restore_safe = Gtk.Button(label="Restore Safe Defaults")
        self.btn_restore_safe.connect("clicked", self._on_restore_safe_defaults_clicked)

        self.btn_undo = Gtk.Button(label="Undo Last Change")
        self.btn_undo.connect("clicked", self._on_undo_clicked)

        self.btn_fw_refresh = Gtk.Button(label="Refresh")
        self.btn_fw_refresh.connect("clicked", lambda _b: self.refresh_async())

        action_row.pack_start(self.btn_restore_safe, False, False, 0)
        action_row.pack_start(self.btn_undo, False, False, 0)
        action_row.pack_end(self.btn_fw_refresh, False, False, 0)
        sbox.pack_start(action_row, False, False, 0)

        box.pack_start(status_frame, False, False, 0)

        # 3. Default Policies & Logging Frame
        pol_frame = Gtk.Frame(label="Default Policies & Logging")
        pbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        pbox.set_border_width(10)
        pol_frame.add(pbox)

        pgrid = Gtk.Grid(column_spacing=12, row_spacing=6)
        pbox.pack_start(pgrid, False, False, 0)

        self.combo_pol_in = self._make_combo(
            [("deny", "Deny (Recommended)"), ("reject", "Reject"), ("allow", "Allow (Risky)")]
        )
        self.combo_pol_out = self._make_combo(
            [("allow", "Allow (Recommended)"), ("deny", "Deny (Lockout Risk!)"), ("reject", "Reject (Lockout Risk!)")]
        )
        self.combo_pol_routed = self._make_combo(
            [("disabled", "Disabled (Default)"), ("deny", "Deny"), ("reject", "Reject"), ("allow", "Allow")]
        )
        self.combo_logging = self._make_combo(
            [(lvl, lvl.capitalize()) for lvl in VALID_LOGGING_LEVELS]
        )

        for combo in (
            self.combo_pol_in,
            self.combo_pol_out,
            self.combo_pol_routed,
            self.combo_logging,
        ):
            combo.set_hexpand(True)
            combo.connect("changed", self._on_policy_combo_changed)

        pgrid.attach(self._bold_label("Incoming:"), 0, 0, 1, 1)
        pgrid.attach(self.combo_pol_in, 1, 0, 1, 1)
        pgrid.attach(self._bold_label("Outgoing:"), 2, 0, 1, 1)
        pgrid.attach(self.combo_pol_out, 3, 0, 1, 1)

        pgrid.attach(self._bold_label("Routed:"), 0, 1, 1, 1)
        pgrid.attach(self.combo_pol_routed, 1, 1, 1, 1)
        pgrid.attach(self._bold_label("Logging:"), 2, 1, 1, 1)
        pgrid.attach(self.combo_logging, 3, 1, 1, 1)

        pol_footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.lbl_policy_hint = Gtk.Label()
        self.lbl_policy_hint.set_xalign(0)
        self.lbl_policy_hint.set_line_wrap(True)
        pol_footer.pack_start(self.lbl_policy_hint, True, True, 0)

        self.btn_apply_policies = Gtk.Button(label="Apply Policies")
        self.btn_apply_policies.get_style_context().add_class("suggested-action")
        self.btn_apply_policies.set_sensitive(False)
        self.btn_apply_policies.connect("clicked", self._on_apply_policies_clicked)
        pol_footer.pack_end(self.btn_apply_policies, False, False, 0)
        pbox.pack_start(pol_footer, False, False, 0)

        box.pack_start(pol_frame, False, False, 0)

        # 4. Firewall Rules Manager Frame
        rules_frame = Gtk.Frame(label="Firewall Rules")
        rbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        rbox.set_border_width(10)
        rules_frame.add(rbox)

        # Rule toolbar
        rbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_add_rule = Gtk.Button(label="Add Rule...")
        self.btn_add_rule.get_style_context().add_class("suggested-action")
        self.btn_add_rule.connect("clicked", lambda _b: self._open_rule_dialog())

        self.btn_from_ports = Gtk.Button(label="From Open Ports...")
        self.btn_from_ports.connect("clicked", self._on_from_open_ports_clicked)

        self.btn_edit_rule = Gtk.Button(label="Edit Selected...")
        self.btn_edit_rule.set_sensitive(False)
        self.btn_edit_rule.connect("clicked", self._on_edit_selected_clicked)

        self.btn_delete_rule = Gtk.Button(label="Delete Selected")
        self.btn_delete_rule.get_style_context().add_class("destructive-action")
        self.btn_delete_rule.set_sensitive(False)
        self.btn_delete_rule.connect("clicked", self._on_delete_selected_clicked)

        rbar.pack_start(self.btn_add_rule, False, False, 0)
        rbar.pack_start(self.btn_from_ports, False, False, 0)
        rbar.pack_start(self.btn_edit_rule, False, False, 0)
        rbar.pack_end(self.btn_delete_rule, False, False, 0)
        rbox.pack_start(rbar, False, False, 0)

        # Filter bar
        fbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.entry_rule_search = Gtk.SearchEntry()
        self.entry_rule_search.set_placeholder_text(
            "Filter by port, IP, comment, protocol..."
        )
        self.entry_rule_search.set_hexpand(True)
        self.entry_rule_search.connect("search-changed", lambda _e: self._populate_rules_table())

        self.combo_filter_dir = self._make_combo(
            [
                ("all", "All Directions"),
                ("in", "Inbound (IN)"),
                ("out", "Outbound (OUT)"),
                ("fwd", "Routed (FWD)"),
            ]
        )
        self.combo_filter_dir.set_active_id("all")
        self.combo_filter_dir.connect("changed", lambda _c: self._populate_rules_table())

        self.combo_filter_action = self._make_combo(
            [
                ("all", "All Actions"),
                ("allow", "Allow"),
                ("deny", "Deny"),
                ("reject", "Reject"),
                ("limit", "Limit"),
            ]
        )
        self.combo_filter_action.set_active_id("all")
        self.combo_filter_action.connect("changed", lambda _c: self._populate_rules_table())

        fbar.pack_start(self.entry_rule_search, True, True, 0)
        fbar.pack_start(self.combo_filter_dir, False, False, 0)
        fbar.pack_start(self.combo_filter_action, False, False, 0)
        rbox.pack_start(fbar, False, False, 0)

        # Rules TreeView (col 0 is hidden rule_id to avoid index-drift on sort/filter)
        self.rules_store = Gtk.ListStore(
            str,  # 0: rule_id (hidden)
            int,  # 1: #
            str,  # 2: Action
            str,  # 3: Dir
            str,  # 4: Port
            str,  # 5: Proto
            str,  # 6: IP (v4/v6)
            str,  # 7: From
            str,  # 8: To
            str,  # 9: Interface
            str,  # 10: Comment
            str,  # 11: Tag
        )
        self.rules_tree = Gtk.TreeView(model=self.rules_store)
        for title, col_id in (
            ("#", 1),
            ("Action", 2),
            ("Dir", 3),
            ("Port", 4),
            ("Proto", 5),
            ("IP", 6),
            ("From (Source)", 7),
            ("To (Dest)", 8),
            ("Iface", 9),
            ("Comment", 10),
            ("Safety", 11),
        ):
            col = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=col_id)
            col.set_sort_column_id(col_id)
            col.set_resizable(True)
            self.rules_tree.append_column(col)

        self.rules_tree.get_selection().connect("changed", self._on_rule_selection_changed)
        self.rules_tree.connect(
            "row-activated",
            lambda _t, _p, _c: GLib.idle_add(self._on_edit_selected_clicked, None),
        )

        rscroll = Gtk.ScrolledWindow()
        rscroll.set_min_content_height(170)
        rscroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        rscroll.add(self.rules_tree)
        rbox.pack_start(rscroll, True, True, 0)

        self.lbl_rules_summary = Gtk.Label()
        self.lbl_rules_summary.set_xalign(0)
        rbox.pack_start(self.lbl_rules_summary, False, False, 0)

        box.pack_start(rules_frame, True, True, 0)

        # 5. Safety Guardrails (Active in Phase 2 Live Mode)
        guard_exp = Gtk.Expander(label="Safety Guardrails & Lockout Protection")
        guard_exp.set_expanded(False)
        gbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        gbox.set_border_width(8)
        guard_exp.add(gbox)

        self.chk_warn_policies = Gtk.CheckButton(
            label="Warn and require confirmation before setting Outgoing=Deny or Incoming=Allow"
        )
        self.chk_warn_policies.set_active(self.controller.guardrails.warn_risky_policies)
        self.chk_warn_policies.connect("toggled", self._on_guardrail_toggled)

        self.chk_warn_protected = Gtk.CheckButton(
            label="Warn before deleting or editing protected rules (SSH port 22, PokoNet LAN DNS port 53)"
        )
        self.chk_warn_protected.set_active(self.controller.guardrails.warn_protected_rules)
        self.chk_warn_protected.connect("toggled", self._on_guardrail_toggled)

        self.chk_auto_revert = Gtk.CheckButton(
            label=f"Enable Dead-Man's Switch ({self.controller.guardrails.auto_revert_seconds}s auto-revert countdown on risky changes)"
        )
        self.chk_auto_revert.set_active(self.controller.guardrails.auto_revert_enabled)
        self.chk_auto_revert.connect("toggled", self._on_guardrail_toggled)

        self.chk_backup_before = Gtk.CheckButton(
            label="Snapshot current UFW rules to ~/.local/share/pokonet/firewall-backups/ before applying changes"
        )
        self.chk_backup_before.set_active(self.controller.guardrails.backup_before_apply)
        self.chk_backup_before.connect("toggled", self._on_guardrail_toggled)

        for chk in (
            self.chk_warn_policies,
            self.chk_warn_protected,
            self.chk_auto_revert,
            self.chk_backup_before,
        ):
            gbox.pack_start(chk, False, False, 0)
        box.pack_start(guard_exp, False, False, 0)

        # 6. Firewall Command & Audit Log Expander
        log_exp = Gtk.Expander(label="Firewall Command & Audit Log")
        log_exp.set_expanded(False)
        lscroll = Gtk.ScrolledWindow()
        lscroll.set_min_content_height(100)
        lscroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)

        self.fw_log_view = Gtk.TextView()
        self.fw_log_view.set_editable(False)
        self.fw_log_view.set_monospace(True)
        self.fw_log_buffer = self.fw_log_view.get_buffer()
        lscroll.add(self.fw_log_view)
        log_exp.add(lscroll)
        box.pack_start(log_exp, False, False, 0)

        self.update_killswitch_status(self._killswitch_active)

    # ------------------------------------------------------------------
    # Small widget & dialog helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _bold_label(text: str) -> Gtk.Label:
        lbl = Gtk.Label()
        lbl.set_markup(f"<b>{GLib.markup_escape_text(text)}</b>")
        lbl.set_xalign(0)
        return lbl

    @staticmethod
    def _make_combo(items: list[tuple[str, str]]) -> Gtk.ComboBoxText:
        combo = Gtk.ComboBoxText()
        for item_id, label in items:
            combo.append(item_id, label)
        return combo

    def _confirm_dialog(
        self, title: str, primary: str, secondary: str, destructive: bool = False
    ) -> bool:
        msg_type = Gtk.MessageType.WARNING if destructive else Gtk.MessageType.QUESTION
        dlg = Gtk.MessageDialog(
            transient_for=self._parent_window,
            flags=Gtk.DialogFlags.MODAL | Gtk.DialogFlags.DESTROY_WITH_PARENT,
            message_type=msg_type,
            buttons=Gtk.ButtonsType.NONE,
            text=primary,
        )
        dlg.set_title(title)
        dlg.format_secondary_text(secondary)
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        ok_btn = dlg.add_button("Confirm", Gtk.ResponseType.OK)
        if destructive:
            ok_btn.get_style_context().add_class("destructive-action")
        else:
            ok_btn.get_style_context().add_class("suggested-action")
        resp = dlg.run()
        dlg.destroy()
        return resp == Gtk.ResponseType.OK

    def _confirm_dialog_async(
        self,
        title: str,
        primary: str,
        secondary: str,
        on_result: Callable[[bool], None],
        destructive: bool = False,
    ) -> None:
        """Show a non-blocking modal confirmation dialog (avoids Gtk.Switch pointer-grab deadlocks)."""
        if self._dialog_open:
            on_result(False)
            return
        self._dialog_open = True
        msg_type = Gtk.MessageType.WARNING if destructive else Gtk.MessageType.QUESTION
        dlg = Gtk.MessageDialog(
            transient_for=self._parent_window,
            flags=Gtk.DialogFlags.MODAL | Gtk.DialogFlags.DESTROY_WITH_PARENT,
            message_type=msg_type,
            buttons=Gtk.ButtonsType.NONE,
            text=primary,
        )
        dlg.set_title(title)
        dlg.format_secondary_text(secondary)
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        ok_btn = dlg.add_button("Confirm", Gtk.ResponseType.OK)
        if destructive:
            ok_btn.get_style_context().add_class("destructive-action")
        else:
            ok_btn.get_style_context().add_class("suggested-action")

        handled = [False]

        def on_response(dialog: Gtk.Dialog, resp: int) -> None:
            if handled[0]:
                return
            handled[0] = True
            self._dialog_open = False
            dialog.destroy()
            on_result(resp == Gtk.ResponseType.OK)

        dlg.connect("response", on_response)
        dlg.show_all()
        dlg.present()

    def _show_error_dialog(self, title: str, message: str) -> None:
        dlg = Gtk.MessageDialog(
            transient_for=self._parent_window,
            flags=Gtk.DialogFlags.MODAL | Gtk.DialogFlags.DESTROY_WITH_PARENT,
            message_type=Gtk.MessageType.ERROR,
            buttons=Gtk.ButtonsType.OK,
            text=title,
        )
        dlg.set_title(title)
        dlg.format_secondary_text(message)
        dlg.connect("response", lambda d, _r: d.destroy())
        dlg.show_all()
        dlg.present()

    def _show_deadman_switch_dialog(
        self, change_summary: str, on_decision: Callable[[bool], None]
    ) -> None:
        """Show a non-blocking countdown dialog; calls `on_decision(True)` ONLY if user confirms.

        Uses `present()` + `response` signal instead of nested `dlg.run()` so GTK main-loop
        events and pointer grabs can never deadlock.
        """
        seconds = max(5, int(self.controller.guardrails.auto_revert_seconds))
        remaining = [seconds]
        timer_id: list[int | None] = [None]
        handled = [False]
        self._dialog_open = True

        dlg = Gtk.MessageDialog(
            transient_for=self._parent_window,
            flags=Gtk.DialogFlags.MODAL | Gtk.DialogFlags.DESTROY_WITH_PARENT,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text="Confirm Risky Firewall Change (Dead-Man's Switch)",
        )
        dlg.set_title("Dead-Man's Switch — Auto-Revert Active")

        def format_msg(sec: int) -> str:
            return (
                f"Applied: {change_summary}\n\n"
                f"Automatically reverting in {sec} second(s) unless you confirm your system is working normally."
            )

        dlg.format_secondary_text(format_msg(remaining[0]))
        btn_revert = dlg.add_button("Revert Now", Gtk.ResponseType.CANCEL)
        btn_revert.get_style_context().add_class("destructive-action")
        btn_keep = dlg.add_button("Keep Changes (System Working OK)", Gtk.ResponseType.OK)
        btn_keep.get_style_context().add_class("suggested-action")

        def finish(kept: bool) -> None:
            if handled[0]:
                return
            handled[0] = True
            self._dialog_open = False
            if timer_id[0] is not None:
                GLib.source_remove(timer_id[0])
                timer_id[0] = None
            dlg.destroy()
            on_decision(kept)

        def on_tick() -> bool:
            if handled[0]:
                timer_id[0] = None
                return False
            remaining[0] -= 1
            if remaining[0] <= 0:
                timer_id[0] = None
                finish(False)
                return False
            dlg.format_secondary_text(format_msg(remaining[0]))
            return True

        dlg.connect("response", lambda _d, resp: finish(resp == Gtk.ResponseType.OK))
        timer_id[0] = GLib.timeout_add_seconds(1, on_tick)
        dlg.show_all()
        dlg.present()

    # ------------------------------------------------------------------
    # Busy State & Async Mutation Runner
    # ------------------------------------------------------------------
    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        can_mutate = (not busy) and self._current_status.helper_ready
        for w in (
            self.switch_fw_enabled,
            self.combo_profile,
            self.btn_apply_profile,
            self.btn_restore_safe,
            self.combo_pol_in,
            self.combo_pol_out,
            self.combo_pol_routed,
            self.combo_logging,
            self.btn_add_rule,
            self.btn_from_ports,
        ):
            w.set_sensitive(can_mutate)
        self.btn_undo.set_sensitive(can_mutate and self.controller.can_undo())
        self.btn_fw_refresh.set_sensitive(not busy)
        if busy:
            self.btn_apply_policies.set_sensitive(False)
            self.btn_edit_rule.set_sensitive(False)
            self.btn_delete_rule.set_sensitive(False)
            self.fw_spinner.start()
        else:
            self.fw_spinner.stop()
            self._on_policy_combo_changed(None)
            self._on_rule_selection_changed(self.rules_tree.get_selection())

    def _run_mutation_async(
        self,
        action_fn: Callable[[], tuple[bool, str]],
        risky: bool = False,
        risk_summary: str = "",
        force: bool = False,
    ) -> None:
        """Run a firewall mutation safely off the main thread, with optional Dead-Man's Switch."""
        if self._busy and not force:
            return
        self._set_busy(True)

        def worker() -> None:
            ok, msg = action_fn()
            status = self.controller.get_status(
                killswitch_active=self._killswitch_active
            )

            def done() -> bool:
                self._current_status = status
                self._set_busy(False)
                self._apply_status_to_ui(status)
                self._on_log(f"Firewall: {msg}")
                if not ok:
                    self._show_error_dialog("Firewall Operation Failed", msg)
                    return False

                should_arm_deadman = (
                    risky
                    and not status.preview_mode
                    and self.controller.guardrails.auto_revert_enabled
                    and self.controller.can_undo()
                )
                if should_arm_deadman:
                    def on_deadman_decision(kept: bool) -> None:
                        if not kept:
                            self._on_log(
                                "Firewall Dead-Man's Switch: Reverting risky change automatically..."
                            )
                            self._run_mutation_async(
                                self.controller.undo_last_change,
                                risky=False,
                                force=True,
                            )
                        else:
                            self._on_log(
                                "Firewall Dead-Man's Switch: User confirmed change."
                            )

                    self._show_deadman_switch_dialog(
                        risk_summary or msg, on_deadman_decision
                    )
                return False

            GLib.idle_add(done)

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------
    # UI State Synchronization
    # ------------------------------------------------------------------
    def _apply_status_to_ui(self, status: FirewallStatus) -> None:
        self._fw_syncing_ui = True
        try:
            if status.preview_mode:
                self.lbl_mode_banner.set_markup(
                    "<span foreground='#e5a50a'><b>Frontend Preview Mode:</b></span> "
                    "<small>Running against simulated in-memory firewall. Live system firewall is untouched.</small>"
                )
            elif not status.helper_ready:
                esc_msg = GLib.markup_escape_text(
                    status.helper_message
                    or "Run 'sudo ./scripts/install-passwordless.sh' to enable live UFW management."
                )
                self.lbl_mode_banner.set_markup(
                    f"<span foreground='#e5a50a'><b>Setup Required (Live UFW):</b></span> "
                    f"<small>{esc_msg}</small>"
                )
            else:
                self.lbl_mode_banner.set_markup(
                    "<span foreground='#2ec27e'><b>Live Mode (UFW via pokonet-helper):</b></span> "
                    "<small>Connected to system UFW with strict validation, pre-change snapshots, and Dead-Man's Switch protection.</small>"
                )

            if not status.helper_ready:
                self.lbl_fw_status.set_markup(
                    "<b>Status:</b> <span foreground='#77767b'><b>Helper Update Needed</b></span> "
                    "<small>(Install/update helper then click Refresh)</small>"
                )
            elif status.enabled:
                self.lbl_fw_status.set_markup(
                    "<b>Status:</b> <span foreground='#2ec27e'><b>ACTIVE</b></span> "
                    f"<small>(Incoming: {GLib.markup_escape_text(status.default_incoming)}, "
                    f"Outgoing: {GLib.markup_escape_text(status.default_outgoing)}, "
                    f"Logging: {GLib.markup_escape_text(status.logging_level)})</small>"
                )
            else:
                self.lbl_fw_status.set_markup(
                    "<b>Status:</b> <span foreground='#e01b24'><b>INACTIVE (Unprotected)</b></span> "
                    "<small>(All UFW rules are currently paused; showing saved rules)</small>"
                )

            self.switch_fw_enabled.set_active(status.enabled)
            self.switch_fw_enabled.set_state(status.enabled)

            self.combo_pol_in.set_active_id(status.default_incoming)
            self.combo_pol_out.set_active_id(status.default_outgoing)
            self.combo_pol_routed.set_active_id(status.default_routed)
            self.combo_logging.set_active_id(status.logging_level)

            if status.active_profile in PROFILE_BY_ID:
                self.combo_profile.set_active_id(status.active_profile)

            self._set_busy(self._busy)
        finally:
            self._fw_syncing_ui = False

        self._on_profile_selection_changed(self.combo_profile)
        self._on_policy_combo_changed(None)
        self._populate_rules_table()
        self._refresh_command_log()

    def _populate_rules_table(self) -> None:
        query = self.entry_rule_search.get_text().strip().lower()
        dir_filter = self.combo_filter_dir.get_active_id() or "all"
        act_filter = self.combo_filter_action.get_active_id() or "all"

        self.rules_store.clear()
        total = len(self._current_status.rules)
        shown = 0
        public_allow_count = 0

        for r in self._current_status.rules:
            if (
                r.action in ("allow", "limit")
                and r.direction == "in"
                and r.source == "any"
            ):
                public_allow_count += 1

            if dir_filter != "all" and r.direction != dir_filter:
                continue
            if act_filter != "all" and r.action != act_filter:
                continue
            if query:
                haystack = " ".join(
                    [
                        str(r.number),
                        r.action,
                        r.direction,
                        r.display_port,
                        r.protocol,
                        r.ip_version,
                        r.display_source,
                        r.display_destination,
                        r.display_interface,
                        r.comment,
                    ]
                ).lower()
                if query not in haystack:
                    continue

            tags: list[str] = []
            if r.is_protected:
                tags.append("Protected")
            if r.is_app_profile:
                tags.append("App Profile")
            if r.direction == "fwd":
                tags.append("Routed")
            ip_label = "v4+v6" if r.ip_version == "both" else r.ip_version
            self.rules_store.append(
                [
                    r.rule_id,
                    r.number,
                    r.action.upper(),
                    r.direction.upper(),
                    r.display_port,
                    r.protocol.upper(),
                    ip_label,
                    r.display_source,
                    r.display_destination,
                    r.display_interface,
                    r.comment or "-",
                    ", ".join(tags),
                ]
            )
            shown += 1

        warn_suffix = ""
        if (
            self._current_status.active_profile == "public_wifi"
            and public_allow_count > 0
        ):
            warn_suffix = (
                f" — <span foreground='#e5a50a'><b>Warning:</b> {public_allow_count} "
                "rule(s) allow inbound traffic from Anywhere on Public Wi-Fi profile</span>"
            )
        self.lbl_rules_summary.set_markup(
            f"<small>Showing {shown} of {total} rule(s). Double-click a rule to edit.{warn_suffix}</small>"
        )
        self._on_rule_selection_changed(self.rules_tree.get_selection())

    def _refresh_command_log(self) -> None:
        lines = self.controller.get_command_log()
        self.fw_log_buffer.set_text("\n".join(lines))
        mark = self.fw_log_buffer.create_mark(
            None, self.fw_log_buffer.get_end_iter(), False
        )
        self.fw_log_view.scroll_to_mark(mark, 0.0, True, 0.0, 1.0)

    def _get_selected_rule(self) -> FirewallRule | None:
        sel = self.rules_tree.get_selection()
        model, it = sel.get_selected()
        if not it:
            return None
        rule_id = model[it][0]
        return next(
            (r for r in self._current_status.rules if r.rule_id == rule_id), None
        )

    # ------------------------------------------------------------------
    # Event Handlers
    # ------------------------------------------------------------------
    def _on_guardrail_toggled(self, _chk: Gtk.CheckButton) -> None:
        g = self.controller.guardrails
        g.warn_risky_policies = self.chk_warn_policies.get_active()
        g.warn_protected_rules = self.chk_warn_protected.get_active()
        g.auto_revert_enabled = self.chk_auto_revert.get_active()
        g.backup_before_apply = self.chk_backup_before.get_active()

    def _on_enabled_switch_changed(self, switch: Gtk.Switch, desired: bool) -> bool:
        if self._fw_syncing_ui:
            return False
        if self._busy or self._dialog_open:
            self._sync_switch(self._current_status.enabled)
            return True

        # Defer dialog & mutation out of Gtk.Switch::state-set so GTK releases the
        # switch's pointer/gesture grab cleanly before any modal dialog opens.
        GLib.idle_add(self._handle_enabled_toggle_deferred, desired)
        return True

    def _sync_switch(self, active: bool) -> None:
        self._fw_syncing_ui = True
        try:
            self.switch_fw_enabled.set_active(active)
            self.switch_fw_enabled.set_state(active)
        finally:
            self._fw_syncing_ui = False

    def _handle_enabled_toggle_deferred(self, desired: bool) -> bool:
        if self._busy or self._dialog_open:
            self._sync_switch(self._current_status.enabled)
            return False

        if not desired:
            def on_confirm(confirmed: bool) -> None:
                if not confirmed:
                    self._sync_switch(self._current_status.enabled)
                    return
                self._run_mutation_async(
                    lambda: self.controller.set_enabled(False),
                    risky=True,
                    risk_summary="Disabled UFW firewall",
                )

            self._confirm_dialog_async(
                "Disable System Firewall?",
                "Disable the UFW Firewall?",
                "Disabling the firewall stops blocking unsolicited inbound connections "
                "until you re-enable it.",
                on_result=on_confirm,
                destructive=True,
            )
            return False

        self._run_mutation_async(
            lambda: self.controller.set_enabled(True),
            risky=False,
        )
        return False

    def _on_profile_selection_changed(self, combo: Gtk.ComboBoxText) -> None:
        pid = combo.get_active_id() or "desktop_safe"
        prof = PROFILE_BY_ID.get(pid)
        if prof:
            self.lbl_profile_desc.set_markup(
                f"<small>{GLib.markup_escape_text(prof.description)}</small>"
            )

    def _on_apply_profile_clicked(self, _btn: Gtk.Button) -> None:
        pid = self.combo_profile.get_active_id()
        prof = PROFILE_BY_ID.get(pid or "")
        if not prof:
            return
        ok_confirm = self._confirm_dialog(
            "Apply Firewall Profile",
            f"Apply '{prof.label}' profile?",
            f"This sets Incoming={prof.default_incoming}, Outgoing={prof.default_outgoing}, "
            f"Routed={prof.default_routed}, Logging={prof.logging_level}, and ensures Firewall is enabled. "
            "Your existing custom rules are preserved.",
            destructive=False,
        )
        if not ok_confirm:
            return
        self._run_mutation_async(lambda: self.controller.apply_profile(prof.profile_id))

    def _on_restore_safe_defaults_clicked(self, _btn: Gtk.Button) -> None:
        dlg = Gtk.MessageDialog(
            transient_for=self._parent_window,
            flags=0,
            message_type=Gtk.MessageType.QUESTION,
            buttons=Gtk.ButtonsType.NONE,
            text="Restore Safe Firewall Defaults?",
        )
        dlg.set_title("Restore Safe Defaults")
        dlg.format_secondary_text(
            "Sets Incoming=deny, Outgoing=allow, Routed=disabled, Logging=low, and enables the firewall.\n\n"
            "Choose whether to keep your existing rules or run a full UFW reset."
        )
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dlg.add_button("Reset Policies Only (Keep Rules)", 1)
        reset_all_btn = dlg.add_button("Full Reset (Policies + Rules)", 2)
        reset_all_btn.get_style_context().add_class("destructive-action")

        resp = dlg.run()
        dlg.destroy()

        if resp == 1:
            self._run_mutation_async(
                lambda: self.controller.restore_safe_defaults(keep_rules=True)
            )
        elif resp == 2:
            if self._confirm_dialog(
                "Confirm Full UFW Reset",
                "Delete ALL custom firewall rules?",
                "This runs 'ufw --force reset' and restores Desktop Safe policies "
                "(Incoming=deny, Outgoing=allow, Enabled). A pre-change backup snapshot is saved first.",
                destructive=True,
            ):
                self._run_mutation_async(
                    lambda: self.controller.restore_safe_defaults(keep_rules=False)
                )

    def _on_undo_clicked(self, _btn: Gtk.Button) -> None:
        self._run_mutation_async(self.controller.undo_last_change)

    def _on_policy_combo_changed(self, _combo: Gtk.ComboBoxText | None) -> None:
        if self._fw_syncing_ui:
            return
        inc = self.combo_pol_in.get_active_id() or "deny"
        out = self.combo_pol_out.get_active_id() or "allow"
        rtd = self.combo_pol_routed.get_active_id() or "disabled"
        log = self.combo_logging.get_active_id() or "low"

        changed = (
            inc != self._current_status.default_incoming
            or out != self._current_status.default_outgoing
            or rtd != self._current_status.default_routed
            or log != self._current_status.logging_level
        )
        self.btn_apply_policies.set_sensitive(
            changed and (not self._busy) and self._current_status.helper_ready
        )

        _errs, warns = validate_default_policies(inc, out, rtd)
        if warns:
            self.lbl_policy_hint.set_markup(
                f"<span foreground='#e01b24'><small><b>Warning:</b> {GLib.markup_escape_text(warns[0])}</small></span>"
            )
        elif changed:
            self.lbl_policy_hint.set_markup(
                "<span foreground='#e5a50a'><small>Unsaved policy changes — click 'Apply Policies' to commit.</small></span>"
            )
        else:
            self.lbl_policy_hint.set_markup(
                "<span foreground='#2ec27e'><small>Safe baseline active (Incoming blocked, Outgoing allowed).</small></span>"
            )

    def _on_apply_policies_clicked(self, _btn: Gtk.Button) -> None:
        inc = self.combo_pol_in.get_active_id() or "deny"
        out = self.combo_pol_out.get_active_id() or "allow"
        rtd = self.combo_pol_routed.get_active_id() or "disabled"
        log = self.combo_logging.get_active_id() or "low"

        errs, warns = validate_default_policies(inc, out, rtd)
        if errs:
            self._show_error_dialog("Invalid Policy", "\n".join(errs))
            return

        if warns and self.controller.guardrails.warn_risky_policies:
            if not self._confirm_dialog(
                "Risky Firewall Policy Change",
                "Are you sure you want to apply risky default policies?",
                "\n\n".join(warns),
                destructive=True,
            ):
                return

        is_risky = out in ("deny", "reject") or inc == "allow"
        self._run_mutation_async(
            lambda: self.controller.set_defaults(inc, out, rtd, log),
            risky=is_risky,
            risk_summary=f"Default policies set to Incoming={inc}, Outgoing={out}, Routed={rtd}",
        )

    def _on_rule_selection_changed(self, selection: Gtk.TreeSelection) -> None:
        _model, it = selection.get_selected()
        can_act = (
            it is not None
            and (not self._busy)
            and self._current_status.helper_ready
            and (self._current_status.enabled or self._current_status.preview_mode)
        )
        self.btn_edit_rule.set_sensitive(can_act)
        self.btn_delete_rule.set_sensitive(can_act)

    def _on_edit_selected_clicked(self, _btn: Gtk.Button | None) -> bool:
        rule = self._get_selected_rule()
        if not rule:
            return False
        if rule.direction == "fwd" or rule.is_app_profile:
            self._show_error_dialog(
                "Inline Edit Not Supported for This Rule",
                "This rule uses a UFW application profile or routed (FWD) rule. "
                "Please delete it and add a new structured rule instead.",
            )
            return False
        self._open_rule_dialog(editing_rule=rule)
        return False

    def _on_delete_selected_clicked(self, _btn: Gtk.Button) -> None:
        rule = self._get_selected_rule()
        if not rule:
            return

        cmd_preview = (
            rule.raw_spec
            if rule.raw_spec
            else format_ufw_command(build_ufw_rule_args(rule))
        )
        extra_warn = ""
        if rule.is_protected and self.controller.guardrails.warn_protected_rules:
            extra_warn = (
                "\n\nWARNING: This appears to be a protected service rule "
                "(SSH or PokoNet LAN DNS). Deleting it could disconnect remote SSH or LAN DNS clients."
            )

        if not self._confirm_dialog(
            "Delete Firewall Rule",
            f"Delete rule #{rule.number}?",
            f"Rule: {cmd_preview}{extra_warn}",
            destructive=True,
        ):
            return

        self._run_mutation_async(
            lambda: self.controller.delete_rule(rule.rule_id),
            risky=rule.is_protected,
            risk_summary=f"Deleted protected rule #{rule.number} ({cmd_preview})",
        )

    # ------------------------------------------------------------------
    # "From Open Ports..." Read-Only Picker Dialog
    # ------------------------------------------------------------------
    def _on_from_open_ports_clicked(self, _btn: Gtk.Button) -> None:
        dlg = Gtk.Dialog(
            title="Create Rule from Open Listening Ports",
            transient_for=self._parent_window,
            flags=0,
        )
        dlg.set_default_size(540, 340)
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        btn_allow_lan = dlg.add_button("Allow LAN Only...", 1)
        btn_allow_lan.get_style_context().add_class("suggested-action")
        btn_block = dlg.add_button("Block External (Deny)...", 2)
        btn_block.get_style_context().add_class("destructive-action")
        btn_allow_lan.set_sensitive(False)
        btn_block.set_sensitive(False)

        content = dlg.get_content_area()
        content.set_border_width(10)
        content.set_spacing(8)

        lbl_info = Gtk.Label()
        lbl_info.set_xalign(0)
        lbl_info.set_line_wrap(True)
        lbl_info.set_markup(
            "<small>Select a currently listening port on this machine (read-only scan via <code>ss</code>) "
            "to pre-fill a firewall rule:</small>"
        )
        content.pack_start(lbl_info, False, False, 0)

        store = Gtk.ListStore(str, str, str, str, str)
        tree = Gtk.TreeView(model=store)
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
            tree.append_column(col)

        def on_sel_changed(sel: Gtk.TreeSelection) -> None:
            _m, it = sel.get_selected()
            btn_allow_lan.set_sensitive(it is not None)
            btn_block.set_sensitive(it is not None)

        tree.get_selection().connect("changed", on_sel_changed)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroll.add(tree)
        content.pack_start(scroll, True, True, 0)

        def load_ports() -> None:
            ports = get_listening_ports()

            def populate() -> bool:
                store.clear()
                for p in ports:
                    store.append(
                        [p.exposure, p.protocol.lower(), p.port, p.bind_address, p.process]
                    )
                return False

            GLib.idle_add(populate)

        threading.Thread(target=load_ports, daemon=True).start()
        dlg.show_all()

        resp = dlg.run()
        selected_rule: FirewallRule | None = None
        if resp in (1, 2):
            model, it = tree.get_selection().get_selected()
            if it:
                proto = model[it][1].lower()
                if proto not in VALID_PROTOCOLS:
                    proto = "tcp"
                port = model[it][2]
                proc = model[it][4]
                clean_proc = "".join(
                    ch for ch in proc if ch.isalnum() or ch in " _.-"
                ).strip()[:40]
                if resp == 1:
                    lan_src = self._preferred_lan_cidr()
                    selected_rule = FirewallRule(
                        action="allow",
                        direction="in",
                        protocol=proto,
                        port=port,
                        source=lan_src,
                        destination="any",
                        comment=f"Allow {clean_proc or 'service'} (LAN)",
                    )
                else:
                    selected_rule = FirewallRule(
                        action="deny",
                        direction="in",
                        protocol=proto,
                        port=port,
                        source="any",
                        destination="any",
                        comment=f"Block {clean_proc or 'service'}",
                    )
        dlg.destroy()

        if selected_rule is not None:
            self._open_rule_dialog(prefill_rule=selected_rule)

    def _preferred_lan_cidr(self) -> str:
        if self._local_subnet:
            try:
                net = ipaddress.ip_network(self._local_subnet, strict=False)
                if net.is_private:
                    return str(net)
            except ValueError:
                pass
        return "192.168.0.0/16"

    # ------------------------------------------------------------------
    # Add / Edit Rule Dialog with Live Validation & UFW Command Preview
    # ------------------------------------------------------------------
    def _open_rule_dialog(
        self,
        editing_rule: FirewallRule | None = None,
        prefill_rule: FirewallRule | None = None,
    ) -> None:
        is_edit = editing_rule is not None
        seed = (editing_rule or prefill_rule or FirewallRule()).normalized()

        dlg = Gtk.Dialog(
            title=f"Edit Firewall Rule #{seed.number}" if is_edit else "Add Firewall Rule",
            transient_for=self._parent_window,
            flags=0,
        )
        dlg.set_default_size(560, 420)
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        btn_save = dlg.add_button(
            "Save Changes" if is_edit else "Add Rule", Gtk.ResponseType.OK
        )
        btn_save.get_style_context().add_class("suggested-action")

        area = dlg.get_content_area()
        area.set_border_width(12)
        area.set_spacing(10)

        grid = Gtk.Grid(column_spacing=10, row_spacing=8)
        area.pack_start(grid, False, False, 0)

        row_idx = 0
        combo_template: Gtk.ComboBoxText | None = None
        if not is_edit:
            combo_template = self._make_combo(
                [(t.template_id, t.label) for t in RULE_TEMPLATES]
            )
            combo_template.set_active_id("custom")
            combo_template.set_hexpand(True)
            grid.attach(self._bold_label("Template:"), 0, row_idx, 1, 1)
            grid.attach(combo_template, 1, row_idx, 2, 1)
            row_idx += 1

        combo_action = self._make_combo(
            [
                ("allow", "Allow"),
                ("deny", "Deny (Drop silently)"),
                ("reject", "Reject (Refuse actively)"),
                ("limit", "Limit (Rate-limit brute force)"),
            ]
        )
        combo_action.set_active_id(seed.action if seed.action in VALID_ACTIONS else "allow")

        combo_dir = self._make_combo(
            [("in", "Inbound (IN)"), ("out", "Outbound (OUT)")]
        )
        combo_dir.set_active_id(seed.direction if seed.direction in VALID_DIRECTIONS else "in")

        combo_proto = self._make_combo(
            [("tcp", "TCP"), ("udp", "UDP"), ("any", "Any (TCP + UDP)")]
        )
        combo_proto.set_active_id(seed.protocol if seed.protocol in VALID_PROTOCOLS else "tcp")

        entry_port = Gtk.Entry()
        entry_port.set_placeholder_text("e.g. 22, 443, 8000:8100, or blank for Any")
        entry_port.set_text(seed.port)
        entry_port.set_hexpand(True)

        entry_source = Gtk.Entry()
        entry_source.set_placeholder_text("any, 192.168.0.0/16, or single IP")
        entry_source.set_text(seed.source)
        entry_source.set_hexpand(True)

        src_quick_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        btn_src_any = Gtk.Button(label="Any")
        btn_src_any.connect("clicked", lambda _b: entry_source.set_text("any"))
        lan_cidr = self._preferred_lan_cidr()
        btn_src_lan = Gtk.Button(label="LAN")
        btn_src_lan.set_tooltip_text(f"Set source to {lan_cidr}")
        btn_src_lan.connect("clicked", lambda _b: entry_source.set_text(lan_cidr))
        src_quick_box.pack_start(btn_src_any, False, False, 0)
        src_quick_box.pack_start(btn_src_lan, False, False, 0)

        entry_dest = Gtk.Entry()
        entry_dest.set_placeholder_text("any or IP/CIDR")
        entry_dest.set_text(seed.destination)
        entry_dest.set_hexpand(True)

        combo_iface = Gtk.ComboBoxText.new_with_entry()
        combo_iface.append("", "")
        for cand_if in (self._active_iface, self._vpn_iface, "tun0"):
            if cand_if and cand_if != "Unknown":
                combo_iface.append(cand_if, cand_if)
        iface_entry = combo_iface.get_child()
        if isinstance(iface_entry, Gtk.Entry):
            iface_entry.set_placeholder_text("Optional (e.g. tun0, eth0 — blank for Any)")
            iface_entry.set_text(seed.interface)

        entry_comment = Gtk.Entry()
        entry_comment.set_placeholder_text("Optional description (e.g. SSH LAN only)")
        entry_comment.set_text(seed.comment)
        entry_comment.set_hexpand(True)

        grid.attach(self._bold_label("Action:"), 0, row_idx, 1, 1)
        grid.attach(combo_action, 1, row_idx, 2, 1)
        row_idx += 1

        grid.attach(self._bold_label("Direction:"), 0, row_idx, 1, 1)
        grid.attach(combo_dir, 1, row_idx, 2, 1)
        row_idx += 1

        grid.attach(self._bold_label("Protocol:"), 0, row_idx, 1, 1)
        grid.attach(combo_proto, 1, row_idx, 2, 1)
        row_idx += 1

        grid.attach(self._bold_label("Port / Range:"), 0, row_idx, 1, 1)
        grid.attach(entry_port, 1, row_idx, 2, 1)
        row_idx += 1

        grid.attach(self._bold_label("From (Source):"), 0, row_idx, 1, 1)
        grid.attach(entry_source, 1, row_idx, 1, 1)
        grid.attach(src_quick_box, 2, row_idx, 1, 1)
        row_idx += 1

        grid.attach(self._bold_label("To (Dest):"), 0, row_idx, 1, 1)
        grid.attach(entry_dest, 1, row_idx, 2, 1)
        row_idx += 1

        grid.attach(self._bold_label("Interface:"), 0, row_idx, 1, 1)
        grid.attach(combo_iface, 1, row_idx, 2, 1)
        row_idx += 1

        grid.attach(self._bold_label("Comment:"), 0, row_idx, 1, 1)
        grid.attach(entry_comment, 1, row_idx, 2, 1)

        # Live Command Preview + Validation Box
        prev_frame = Gtk.Frame(label="Command Preview & Safety Validation")
        pbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        pbox.set_border_width(8)
        prev_frame.add(pbox)

        lbl_cmd_preview = Gtk.Label()
        lbl_cmd_preview.set_xalign(0)
        lbl_cmd_preview.set_line_wrap(True)
        lbl_cmd_preview.set_selectable(True)
        pbox.pack_start(lbl_cmd_preview, False, False, 0)

        lbl_validation = Gtk.Label()
        lbl_validation.set_xalign(0)
        lbl_validation.set_line_wrap(True)
        pbox.pack_start(lbl_validation, False, False, 0)

        area.pack_start(prev_frame, False, False, 0)

        def build_candidate() -> FirewallRule:
            iface_val = (
                iface_entry.get_text().strip()
                if isinstance(iface_entry, Gtk.Entry)
                else ""
            )
            return FirewallRule(
                action=combo_action.get_active_id() or "allow",
                direction=combo_dir.get_active_id() or "in",
                protocol=combo_proto.get_active_id() or "tcp",
                port=entry_port.get_text(),
                source=entry_source.get_text() or "any",
                destination=entry_dest.get_text() or "any",
                interface=iface_val,
                comment=entry_comment.get_text(),
                rule_id=seed.rule_id,
                number=seed.number,
            ).normalized()

        state: dict[str, list[str]] = {"errors": [], "warnings": []}

        def refresh_validation(*_args) -> None:
            cand = build_candidate()
            errs, warns = validate_rule(cand)
            if not errs:
                warns.extend(
                    detect_duplicate_or_conflict(
                        cand,
                        self._current_status.rules,
                        ignore_rule_id=seed.rule_id if is_edit else None,
                    )
                )
            state["errors"] = errs
            state["warnings"] = warns

            cmd_str = format_ufw_command(build_ufw_rule_args(cand))
            lbl_cmd_preview.set_markup(
                f"<tt>{GLib.markup_escape_text(cmd_str)}</tt>"
            )

            if errs:
                lbl_validation.set_markup(
                    "<span foreground='#e01b24'><b>Error:</b> "
                    + GLib.markup_escape_text(" ".join(errs))
                    + "</span>"
                )
                btn_save.set_sensitive(False)
            elif warns:
                lbl_validation.set_markup(
                    "<span foreground='#e5a50a'><b>Warning:</b> "
                    + GLib.markup_escape_text(" ".join(warns))
                    + "</span>"
                )
                btn_save.set_sensitive(True)
            else:
                lbl_validation.set_markup(
                    "<span foreground='#2ec27e'><b>Valid rule</b> — safe syntax, ready to apply.</span>"
                )
                btn_save.set_sensitive(True)

        if combo_template is not None:
            def on_template_changed(c: Gtk.ComboBoxText) -> None:
                tpl = TEMPLATE_BY_ID.get(c.get_active_id() or "custom")
                if not tpl or tpl.template_id == "custom":
                    return
                combo_action.set_active_id(tpl.action)
                combo_dir.set_active_id(tpl.direction)
                combo_proto.set_active_id(tpl.protocol)
                entry_port.set_text(tpl.port)
                entry_source.set_text(
                    self._preferred_lan_cidr()
                    if tpl.source == "192.168.0.0/16"
                    else tpl.source
                )
                entry_dest.set_text(tpl.destination)
                entry_comment.set_text(tpl.comment)
                refresh_validation()

            combo_template.connect("changed", on_template_changed)

        for widget, sig in (
            (combo_action, "changed"),
            (combo_dir, "changed"),
            (combo_proto, "changed"),
            (entry_port, "changed"),
            (entry_source, "changed"),
            (entry_dest, "changed"),
            (entry_comment, "changed"),
        ):
            widget.connect(sig, refresh_validation)
        if isinstance(iface_entry, Gtk.Entry):
            iface_entry.connect("changed", refresh_validation)

        refresh_validation()
        dlg.show_all()

        while True:
            resp = dlg.run()
            if resp != Gtk.ResponseType.OK:
                dlg.destroy()
                return

            cand = build_candidate()
            refresh_validation()
            if state["errors"]:
                continue

            if state["warnings"]:
                confirmed = self._confirm_dialog(
                    "Confirm Firewall Rule Warnings",
                    "Proceed despite warning(s)?",
                    "\n\n".join(state["warnings"]),
                    destructive=True,
                )
                if not confirmed:
                    continue

            is_high_risk = any("HIGH RISK" in w for w in state["warnings"]) or (
                is_edit and editing_rule is not None and editing_rule.is_protected
            )
            cmd_preview = format_ufw_command(build_ufw_rule_args(cand))
            dlg.destroy()

            if is_edit:
                self._run_mutation_async(
                    lambda: self.controller.update_rule(seed.rule_id, cand),
                    risky=is_high_risk,
                    risk_summary=f"Edited rule #{seed.number} -> {cmd_preview}",
                )
            else:
                self._run_mutation_async(
                    lambda: self.controller.add_rule(cand),
                    risky=is_high_risk,
                    risk_summary=f"Added rule: {cmd_preview}",
                )
            return
