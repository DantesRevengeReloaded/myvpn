"""Pure unit tests for PokoNet Phase 1 Firewall models, validation, and preview controller.

These tests run completely in-memory and NEVER invoke ufw, nft, iptables, or sudo.
"""

import json
from pathlib import Path
import tempfile
import unittest

from pokonet.firewall import (
    FIREWALL_PROFILES,
    RULE_TEMPLATES,
    FirewallGuardrails,
    FirewallRule,
    LiveFirewallController,
    PreviewFirewallController,
    build_ufw_rule_args,
    detect_duplicate_or_conflict,
    format_ufw_command,
    parse_ufw_added_rules,
    parse_ufw_helper_payload,
    parse_ufw_numbered_rules,
    parse_ufw_status_verbose,
    save_firewall_snapshot,
    validate_default_policies,
    validate_rule,
)


class TestFirewallValidation(unittest.TestCase):
    def test_valid_rules_pass_without_errors(self) -> None:
        valid_cases = [
            FirewallRule(
                action="allow",
                direction="in",
                protocol="tcp",
                port="443",
                source="any",
                destination="any",
                comment="HTTPS",
            ),
            FirewallRule(
                action="limit",
                direction="in",
                protocol="tcp",
                port="22",
                source="192.168.0.0/16",
                destination="any",
                interface="eth0",
                comment="SSH (LAN only)",
            ),
            FirewallRule(
                action="allow",
                direction="in",
                protocol="tcp",
                port="8000:8100",
                source="198.51.100.0/24",
                destination="198.51.100.10",
                comment="Dev range",
            ),
            FirewallRule(
                action="deny",
                direction="out",
                protocol="udp",
                port="5353",
                source="any",
                destination="203.0.113.5",
            ),
            FirewallRule(
                action="allow",
                direction="in",
                protocol="tcp",
                port="80",
                source="2001:db8::/32",
                destination="2001:db8::1",
            ),
        ]
        for rule in valid_cases:
            errs, _warns = validate_rule(rule)
            self.assertEqual(errs, [], f"Unexpected errors for {rule}: {errs}")

    def test_invalid_ports_and_injections_rejected(self) -> None:
        bad_ports = [
            ("0", "tcp"),
            ("65536", "tcp"),
            ("8100:8000", "tcp"),
            ("8000:8000", "tcp"),
            ("8000:8100", "any"),  # UFW requires tcp/udp for ranges
            ("22; rm -rf /", "tcp"),
            ("abc", "tcp"),
        ]
        for port, proto in bad_ports:
            rule = FirewallRule(port=port, protocol=proto)
            errs, _ = validate_rule(rule)
            self.assertTrue(errs, f"Expected validation error for port={port!r}, proto={proto!r}")

    def test_invalid_ip_cidr_and_mixed_ip_versions_rejected(self) -> None:
        for bad_src in ("999.999.999.999", "192.0.2.1; id", "not-an-ip"):
            errs, _ = validate_rule(FirewallRule(port="80", source=bad_src))
            self.assertTrue(errs, f"Expected error for source={bad_src!r}")

        # Mixed IPv4 source + IPv6 destination must be rejected
        errs, _ = validate_rule(
            FirewallRule(
                port="80",
                protocol="tcp",
                source="192.0.2.0/24",
                destination="2001:db8::1",
            )
        )
        self.assertTrue(any("IPv4" in e and "IPv6" in e for e in errs))

    def test_invalid_interface_and_comment_rejected(self) -> None:
        errs_if, _ = validate_rule(FirewallRule(port="80", interface="eth0; reboot"))
        self.assertTrue(errs_if)

        errs_cmt, _ = validate_rule(FirewallRule(port="80", comment="bad'quote$(id)"))
        self.assertTrue(errs_cmt)

    def test_risky_rules_surface_warnings(self) -> None:
        # Blocking all outgoing traffic anywhere
        errs, warns = validate_rule(
            FirewallRule(action="deny", direction="out", protocol="any", port="", source="any", destination="any")
        )
        self.assertEqual(errs, [])
        self.assertTrue(any("HIGH RISK" in w for w in warns))

        # Exposing SSH to Anywhere
        errs, warns = validate_rule(
            FirewallRule(action="allow", direction="in", protocol="tcp", port="22", source="any")
        )
        self.assertEqual(errs, [])
        self.assertTrue(any("Port 22" in w for w in warns))

        # Blocking outbound DNS
        errs, warns = validate_rule(
            FirewallRule(action="deny", direction="out", protocol="udp", port="53", source="any")
        )
        self.assertEqual(errs, [])
        self.assertTrue(any("DNS" in w for w in warns))

    def test_default_policy_warnings(self) -> None:
        errs, warns = validate_default_policies("deny", "allow", "disabled")
        self.assertEqual(errs, [])
        self.assertEqual(warns, [])

        errs, warns = validate_default_policies("allow", "deny", "disabled")
        self.assertEqual(errs, [])
        self.assertTrue(any("LOCKOUT RISK" in w for w in warns))
        self.assertTrue(any("SECURITY RISK" in w for w in warns))

    def test_duplicate_and_conflict_detection(self) -> None:
        existing = [
            FirewallRule(
                action="allow",
                direction="in",
                protocol="tcp",
                port="22",
                source="192.168.0.0/16",
                destination="any",
                number=1,
            )
        ]
        dup = FirewallRule(
            action="allow",
            direction="in",
            protocol="tcp",
            port="22",
            source="192.168.0.0/16",
            destination="any",
        )
        dup_warns = detect_duplicate_or_conflict(dup, existing)
        self.assertTrue(any("Duplicate" in w for w in dup_warns))

        conflict = FirewallRule(
            action="deny",
            direction="in",
            protocol="tcp",
            port="22",
            source="192.168.0.0/16",
            destination="any",
        )
        conflict_warns = detect_duplicate_or_conflict(conflict, existing)
        self.assertTrue(any("Conflicts" in w for w in conflict_warns))

        # Editing the same rule ignores itself
        self.assertEqual(
            detect_duplicate_or_conflict(dup, existing, ignore_rule_id=existing[0].rule_id),
            [],
        )

    def test_ufw_command_builder(self) -> None:
        rule = FirewallRule(
            action="limit",
            direction="in",
            protocol="tcp",
            port="22",
            source="192.168.0.0/16",
            destination="any",
            interface="eth0",
            comment="SSH LAN",
        )
        args = build_ufw_rule_args(rule)
        self.assertEqual(
            args,
            [
                "limit",
                "in",
                "on",
                "eth0",
                "proto",
                "tcp",
                "from",
                "192.168.0.0/16",
                "to",
                "any",
                "port",
                "22",
                "comment",
                "SSH LAN",
            ],
        )
        cmd = format_ufw_command(args)
        self.assertIn("ufw limit in on eth0 proto tcp from 192.168.0.0/16 to any port 22 comment", cmd)

    def test_all_templates_and_profiles_are_valid(self) -> None:
        for tpl in RULE_TEMPLATES:
            if tpl.template_id == "custom":
                continue
            rule = FirewallRule(
                action=tpl.action,
                direction=tpl.direction,
                protocol=tpl.protocol,
                port=tpl.port,
                source=tpl.source,
                destination=tpl.destination,
                comment=tpl.comment,
            )
            errs, _ = validate_rule(rule)
            self.assertEqual(errs, [], f"Template {tpl.template_id} invalid: {errs}")

        for prof in FIREWALL_PROFILES:
            errs, warns = validate_default_policies(
                prof.default_incoming, prof.default_outgoing, prof.default_routed
            )
            self.assertEqual(errs, [])
            self.assertEqual(warns, [], f"Built-in safe profile {prof.profile_id} should have no warnings")


class TestPreviewFirewallController(unittest.TestCase):
    def test_full_preview_lifecycle_and_undo(self) -> None:
        ctrl = PreviewFirewallController()
        st = ctrl.get_status()
        self.assertTrue(st.preview_mode)
        self.assertTrue(st.enabled)
        initial_count = len(st.rules)
        self.assertGreaterEqual(initial_count, 2)
        self.assertFalse(ctrl.can_undo())

        # Disable & undo
        ok, _ = ctrl.set_enabled(False)
        self.assertTrue(ok)
        self.assertFalse(ctrl.get_status().enabled)
        self.assertTrue(ctrl.can_undo())
        ok, _ = ctrl.undo_last_change()
        self.assertTrue(ok)
        self.assertTrue(ctrl.get_status().enabled)

        # Add rule
        new_rule = FirewallRule(
            action="allow",
            direction="in",
            protocol="tcp",
            port="8080",
            source="198.51.100.0/24",
            comment="Test HTTP",
        )
        ok, msg = ctrl.add_rule(new_rule)
        self.assertTrue(ok, msg)
        st = ctrl.get_status()
        self.assertEqual(len(st.rules), initial_count + 1)
        added = st.rules[-1]
        self.assertEqual(added.number, initial_count + 1)
        self.assertEqual(added.port, "8080")

        # Edit rule preserves rule_id and renumbers cleanly
        edited = FirewallRule(
            action="deny",
            direction="in",
            protocol="tcp",
            port="8081",
            source="198.51.100.0/24",
            comment="Edited HTTP",
        )
        ok, msg = ctrl.update_rule(added.rule_id, edited)
        self.assertTrue(ok, msg)
        st = ctrl.get_status()
        updated = next(r for r in st.rules if r.rule_id == added.rule_id)
        self.assertEqual(updated.action, "deny")
        self.assertEqual(updated.port, "8081")

        # Delete rule renumbers remaining rules sequentially 1..N
        ok, msg = ctrl.delete_rule(added.rule_id)
        self.assertTrue(ok, msg)
        st = ctrl.get_status()
        self.assertEqual(len(st.rules), initial_count)
        self.assertEqual([r.number for r in st.rules], list(range(1, initial_count + 1)))

        # Apply profile & restore safe defaults
        ok, _ = ctrl.set_defaults("deny", "deny", "disabled", "high")
        self.assertTrue(ok)
        self.assertEqual(ctrl.get_status().default_outgoing, "deny")

        ok, _ = ctrl.restore_safe_defaults(keep_rules=True)
        self.assertTrue(ok)
        st = ctrl.get_status()
        self.assertEqual(st.default_incoming, "deny")
        self.assertEqual(st.default_outgoing, "allow")
        self.assertEqual(st.logging_level, "low")
        self.assertTrue(st.enabled)

    def test_protected_rule_flag(self) -> None:
        ssh_rule = FirewallRule(action="limit", direction="in", protocol="tcp", port="22")
        dns_rule = FirewallRule(
            action="allow", direction="in", protocol="udp", port="53", comment="PokoNet LAN DNS"
        )
        normal_rule = FirewallRule(action="allow", direction="in", protocol="tcp", port="8080")
        self.assertTrue(ssh_rule.is_protected)
        self.assertTrue(dns_rule.is_protected)
        self.assertFalse(normal_rule.is_protected)


class TestUfwParsersAndSnapshots(unittest.TestCase):
    def test_parse_ufw_status_verbose_active_and_inactive(self) -> None:
        active_out = (
            "Status: active\n"
            "Logging: on (low)\n"
            "Default: deny (incoming), allow (outgoing), disabled (routed)\n"
            "New profiles: skip\n"
        )
        parsed = parse_ufw_status_verbose(active_out)
        self.assertTrue(parsed["enabled"])
        self.assertEqual(parsed["incoming"], "deny")
        self.assertEqual(parsed["outgoing"], "allow")
        self.assertEqual(parsed["routed"], "disabled")
        self.assertEqual(parsed["logging"], "low")

        off_out = "Status: active\nLogging: off\nDefault: reject (incoming), allow (outgoing), deny (routed)\n"
        parsed_off = parse_ufw_status_verbose(off_out)
        self.assertEqual(parsed_off["logging"], "off")
        self.assertEqual(parsed_off["incoming"], "reject")
        self.assertEqual(parsed_off["routed"], "deny")

        inactive = parse_ufw_status_verbose("Status: inactive\n")
        self.assertFalse(inactive["enabled"])
        self.assertIsNone(inactive["incoming"])

    def test_parse_ufw_numbered_rules_all_variants(self) -> None:
        sample = (
            "Status: active\n\n"
            "     To                         Action      From\n"
            "     --                         ------      ----\n"
            "[ 1] 53/udp                     ALLOW IN    192.168.0.0/16             # PokoNet LAN DNS\n"
            "[ 2] 22/tcp                     LIMIT IN    198.51.100.0/24            # SSH LAN\n"
            "[ 3] 8000:8100/tcp on eth0      ALLOW IN    192.0.2.0/24\n"
            "[ 4] Anywhere                   ALLOW OUT   Anywhere on tun0 (out)\n"
            "[ 5] 192.0.2.10 8080/tcp        DENY IN     203.0.113.5                # Block bad peer\n"
            "[ 6] 53/udp (v6)                ALLOW IN    Anywhere (v6)              # DNS v6\n"
            "[ 7] OpenSSH                    ALLOW IN    Anywhere\n"
            "[ 8] 80/tcp                     ALLOW FWD   Anywhere                   # Forwarded\n"
        )
        rules = parse_ufw_numbered_rules(sample)
        self.assertEqual(len(rules), 8)

        # Rule 1: LAN DNS
        self.assertEqual((rules[0].number, rules[0].action, rules[0].direction, rules[0].port, rules[0].protocol), (1, "allow", "in", "53", "udp"))
        self.assertEqual(rules[0].source, "192.168.0.0/16")
        self.assertEqual(rules[0].comment, "PokoNet LAN DNS")
        self.assertEqual(rules[0].ip_version, "v4")
        self.assertTrue(rules[0].is_protected)

        # Rule 2: SSH limit
        self.assertEqual((rules[1].action, rules[1].port, rules[1].source), ("limit", "22", "198.51.100.0/24"))

        # Rule 3: Port range + interface
        self.assertEqual((rules[2].port, rules[2].protocol, rules[2].interface), ("8000:8100", "tcp", "eth0"))

        # Rule 4: Outbound on tun0 with (out) attribute stripped
        self.assertEqual((rules[3].direction, rules[3].interface, rules[3].source), ("out", "tun0", "any"))

        # Rule 5: Explicit destination IP + port + source IP
        self.assertEqual((rules[4].destination, rules[4].port, rules[4].source), ("192.0.2.10", "8080", "203.0.113.5"))

        # Rule 6: IPv6 rule
        self.assertEqual((rules[5].port, rules[5].ip_version, rules[5].source), ("53", "v6", "any"))

        # Rule 7: App profile
        self.assertTrue(rules[6].is_app_profile)
        self.assertEqual(rules[6].port, "OpenSSH")

        # Rule 8: Routed FWD rule
        self.assertEqual(rules[7].direction, "fwd")

    def test_parse_ufw_added_rules_fallback_when_inactive(self) -> None:
        added_out = (
            "Added user rules (see 'ufw status' for running firewall):\n"
            "ufw allow in from 192.168.0.0/16 to any port 53 proto udp comment 'PokoNet LAN DNS'\n"
            "ufw limit 22/tcp\n"
        )
        rules = parse_ufw_added_rules(added_out)
        self.assertEqual(len(rules), 2)
        self.assertEqual((rules[0].port, rules[0].protocol, rules[0].source, rules[0].comment), ("53", "udp", "192.168.0.0/16", "PokoNet LAN DNS"))
        self.assertEqual((rules[1].action, rules[1].port, rules[1].protocol), ("limit", "22", "tcp"))

        # Full inactive payload still populates defaults and saved rules
        payload = {
            "backend": "ufw",
            "ufw_installed": True,
            "enabled": False,
            "status_verbose": "Status: inactive\n",
            "status_numbered": "Status: inactive\n",
            "show_added": added_out,
            "conf_defaults": {
                "incoming": "deny",
                "outgoing": "allow",
                "routed": "disabled",
                "logging": "medium",
            },
        }
        status = parse_ufw_helper_payload(payload, killswitch_active=True)
        self.assertFalse(status.enabled)
        self.assertTrue(status.helper_ready)
        self.assertTrue(status.killswitch_active)
        self.assertEqual(status.logging_level, "medium")
        self.assertEqual(len(status.rules), 2)

    def test_snapshot_backup_and_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            p1 = save_firewall_snapshot("change1", {"enabled": True}, backup_dir=bdir, keep_last=2)
            p2 = save_firewall_snapshot("change2", {"enabled": True}, backup_dir=bdir, keep_last=2)
            p3 = save_firewall_snapshot("change3", {"enabled": True}, backup_dir=bdir, keep_last=2)
            self.assertIsNotNone(p1)
            self.assertIsNotNone(p3)
            files = sorted(bdir.glob("ufw-snapshot-*.json"))
            self.assertLessEqual(len(files), 2)
            assert p3 is not None
            data = json.loads(p3.read_text(encoding="utf-8"))
            self.assertEqual(data["label"], "change3")


class _FakeUfwHelper:
    """In-memory mock of `pokonet-helper fw-*` for 100% safe Phase 2 controller tests."""

    def __init__(self) -> None:
        self.enabled = True
        self.incoming = "deny"
        self.outgoing = "allow"
        self.routed = "disabled"
        self.logging = "low"
        self.rules: list[str] = [
            "53/udp                     ALLOW IN    192.168.0.0/16             # PokoNet LAN DNS",
            "22/tcp                     LIMIT IN    192.168.0.0/16             # SSH LAN",
        ]
        self.calls: list[list[str]] = []

    def _render_numbered(self) -> str:
        if not self.enabled:
            return "Status: inactive\n"
        lines = ["Status: active", "", "     To                         Action      From", "     --                         ------      ----"]
        for idx, raw in enumerate(self.rules, start=1):
            lines.append(f"[{idx:2d}] {raw}")
        return "\n".join(lines) + "\n"

    def _render_verbose(self) -> str:
        if not self.enabled:
            return "Status: inactive\n"
        log_str = "off" if self.logging == "off" else f"on ({self.logging})"
        return (
            f"Status: active\n"
            f"Logging: {log_str}\n"
            f"Default: {self.incoming} (incoming), {self.outgoing} (outgoing), {self.routed} (routed)\n"
        )

    def _format_rule_line(self, spec: dict, v6: bool = False) -> str:
        port = spec.get("port") or ""
        proto = spec.get("protocol") or "any"
        dst = spec.get("destination") or "any"
        src = spec.get("source") or "any"
        act = spec["action"].upper()
        direction = spec["direction"].upper()
        cmt = f" # {spec['comment']}" if spec.get("comment") else ""
        if port:
            to_col = f"{port}/{proto}" if proto != "any" else port
        else:
            to_col = "Anywhere"
        if dst != "any":
            to_col = f"{dst} {to_col}" if port else dst
        from_col = "Anywhere" if src == "any" else src
        if v6:
            to_col += " (v6)"
            from_col += " (v6)"
        return f"{to_col:<26} {act} {direction:<7} {from_col:<26}{cmt}".rstrip()

    def __call__(self, args: list[str]) -> tuple[int, str, str]:
        self.calls.append(list(args))
        action = args[0]
        if action == "fw-status":
            payload = {
                "backend": "ufw",
                "ufw_installed": True,
                "enabled": self.enabled,
                "status_verbose": self._render_verbose(),
                "status_numbered": self._render_numbered(),
                "show_added": "",
                "conf_defaults": {
                    "incoming": self.incoming,
                    "outgoing": self.outgoing,
                    "routed": self.routed,
                    "logging": self.logging,
                },
            }
            return 0, json.dumps(payload), ""
        if action == "fw-enable":
            self.enabled = True
            return 0, "Firewall is active\n", ""
        if action == "fw-disable":
            self.enabled = False
            return 0, "Firewall stopped\n", ""
        if action == "fw-default":
            d, p = args[1], args[2]
            if d == "incoming":
                self.incoming = p
            elif d == "outgoing":
                self.outgoing = p
            elif d == "routed":
                self.routed = p
            return 0, f"Default {d} policy changed to '{p}'\n", ""
        if action == "fw-logging":
            self.logging = args[1]
            return 0, f"Logging set to {args[1]}\n", ""
        if action == "fw-add":
            spec = json.loads(args[1])
            self.rules.append(self._format_rule_line(spec, v6=False))
            # Simulate UFW dual-stack add when both source and destination are 'any'
            if (spec.get("source") or "any") == "any" and (spec.get("destination") or "any") == "any":
                self.rules.append(self._format_rule_line(spec, v6=True))
            return 0, "Rule added\n", ""
        if action == "fw-delete":
            idx = int(args[1]) - 1
            if not (0 <= idx < len(self.rules)):
                return 1, "", "Rule out of range"
            self.rules.pop(idx)
            return 0, "Rule deleted\n", ""
        if action == "fw-edit":
            idx = int(args[1]) - 1
            spec = json.loads(args[3])
            if not (0 <= idx < len(self.rules)):
                return 1, "", "Rule out of range"
            self.rules[idx] = self._format_rule_line(spec, v6=False)
            return 0, "Rule updated safely.\n", ""
        if action == "fw-reset-safe":
            if args[1] == "reset":
                self.rules.clear()
            self.incoming = "deny"
            self.outgoing = "allow"
            self.routed = "disabled"
            self.logging = "low"
            self.enabled = True
            return 0, "Restored safe defaults.\n", ""
        return 2, "", "Invalid arguments."


class TestLiveFirewallControllerMocked(unittest.TestCase):
    def test_detects_outdated_and_missing_helper_gracefully(self) -> None:
        ctrl_outdated = LiveFirewallController(
            helper_runner=lambda _a: (2, "", "Invalid arguments.\n")
        )
        st = ctrl_outdated.get_status()
        self.assertFalse(st.preview_mode)
        self.assertFalse(st.helper_ready)
        self.assertIn("install-passwordless.sh", st.helper_message)

        ctrl_missing = LiveFirewallController(
            helper_runner=lambda _a: (127, "", "Passwordless helper not installed.")
        )
        st2 = ctrl_missing.get_status()
        self.assertFalse(st2.helper_ready)

    def test_live_controller_mutations_snapshots_and_rollbacks(self) -> None:
        fake = _FakeUfwHelper()
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            ctrl = LiveFirewallController(
                guardrails=FirewallGuardrails(backup_before_apply=True),
                helper_runner=fake,
                backup_dir=bdir,
            )
            st0 = ctrl.get_status()
            self.assertTrue(st0.helper_ready)
            self.assertFalse(st0.preview_mode)
            self.assertEqual(len(st0.rules), 2)

            # 1. Disable firewall + rollback (Dead-Man's Switch path)
            ok, _ = ctrl.set_enabled(False)
            self.assertTrue(ok)
            self.assertFalse(ctrl.get_status().enabled)
            self.assertTrue(ctrl.can_undo())
            ok, _ = ctrl.undo_last_change()
            self.assertTrue(ok)
            self.assertTrue(ctrl.get_status().enabled)

            # 2. Risky policy change + rollback
            ok, _ = ctrl.set_defaults("deny", "deny", "disabled", "high")
            self.assertTrue(ok)
            st_p = ctrl.get_status()
            self.assertEqual(st_p.default_outgoing, "deny")
            self.assertEqual(st_p.logging_level, "high")
            ok, _ = ctrl.undo_last_change()
            self.assertTrue(ok)
            st_p2 = ctrl.get_status()
            self.assertEqual(st_p2.default_outgoing, "allow")
            self.assertEqual(st_p2.logging_level, "low")

            # 3. Dual-stack add (v4 + v6) + rollback deletes BOTH added rules cleanly
            ok, msg = ctrl.add_rule(
                FirewallRule(action="allow", direction="in", protocol="tcp", port="8080", source="any", comment="Web")
            )
            self.assertTrue(ok, msg)
            self.assertEqual(len(ctrl.get_status().rules), 4)
            ok, msg = ctrl.undo_last_change()
            self.assertTrue(ok, msg)
            self.assertEqual(len(ctrl.get_status().rules), 2)

            # 4. Safe edit + rollback
            target = ctrl.get_status().rules[1]
            ok, msg = ctrl.update_rule(
                target.rule_id,
                FirewallRule(action="allow", direction="in", protocol="tcp", port="2222", source="192.168.0.0/16", comment="Alt SSH"),
            )
            self.assertTrue(ok, msg)
            self.assertEqual(ctrl.get_status().rules[1].port, "2222")

            # 5. Delete rule + rollback restores deleted rule
            del_target = ctrl.get_status().rules[1]
            ok, msg = ctrl.delete_rule(del_target.rule_id)
            self.assertTrue(ok, msg)
            self.assertEqual(len(ctrl.get_status().rules), 1)
            ok, msg = ctrl.undo_last_change()
            self.assertTrue(ok, msg)
            self.assertEqual(len(ctrl.get_status().rules), 2)

            # 6. Pre-change snapshots were saved in backup_dir
            snaps = list(bdir.glob("ufw-snapshot-*.json"))
            self.assertGreaterEqual(len(snaps), 1)

            # 7. Restore safe defaults (keep vs reset)
            ok, _ = ctrl.restore_safe_defaults(keep_rules=True)
            self.assertTrue(ok)
            self.assertEqual(len(ctrl.get_status().rules), 2)
            ok, _ = ctrl.restore_safe_defaults(keep_rules=False)
            self.assertTrue(ok)
            self.assertEqual(len(ctrl.get_status().rules), 0)
            self.assertEqual(ctrl.get_status().default_outgoing, "allow")


if __name__ == "__main__":
    unittest.main()
