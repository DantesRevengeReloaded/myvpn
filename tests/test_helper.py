"""Security unit tests for scripts/pokonet-helper."""

import importlib.machinery
import importlib.util
import tempfile
import unittest
from pathlib import Path

HELPER_PATH = Path(__file__).resolve().parent.parent / "scripts" / "pokonet-helper"


def _load_helper():
    loader = importlib.machinery.SourceFileLoader("pokonet_helper", str(HELPER_PATH))
    spec = importlib.util.spec_from_loader("pokonet_helper", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestPokoNetHelperSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.helper = _load_helper()

    def test_validate_ovpn_allows_safe_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "active.ovpn"
            cfg.write_text(
                "client\nremote 1.2.3.4 1194\nredirect-gateway def1\ndhcp-option DNS 1.1.1.1\n",
                encoding="utf-8",
            )
            self.helper.validate_ovpn_file(cfg)

    def test_validate_ovpn_blocks_command_execution_directives(self) -> None:
        for bad_line in (
            "up /bin/sh -c id",
            "down /tmp/evil.sh",
            "plugin /tmp/evil.so",
            "script-security 2",
            "route-up /tmp/evil.sh",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                cfg = Path(tmp) / "active.ovpn"
                cfg.write_text(f"client\n{bad_line}\n", encoding="utf-8")
                with self.assertRaises(PermissionError, msg=f"Failed to block: {bad_line}"):
                    self.helper.validate_ovpn_file(cfg)

    def test_validate_run_path_blocks_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp) / "run"
            allowed.mkdir()
            valid = allowed / "active.ovpn"
            valid.write_text("client\n", encoding="utf-8")
            self.assertEqual(
                self.helper.validate_run_path(str(valid), allowed),
                valid.resolve(),
            )

            # Path traversal outside run/
            with self.assertRaises(PermissionError):
                self.helper.validate_run_path(str(allowed / ".." / "outside.ovpn"), allowed)

            # Symlink inside run/ pointing outside
            outside = Path(tmp) / "outside.ovpn"
            outside.write_text("client\n", encoding="utf-8")
            link = allowed / "link.ovpn"
            link.symlink_to(outside)
            with self.assertRaises(PermissionError):
                self.helper.validate_run_path(str(link), allowed)

    def test_validate_ipv4_and_killswitch_ruleset(self) -> None:
        self.assertEqual(self.helper.validate_ipv4("198.51.100.10"), "198.51.100.10")
        with self.assertRaises(ValueError):
            self.helper.validate_ipv4("1.2.3.4; rm -rf /")

        rules = self.helper.build_killswitch_ruleset("198.51.100.10")
        self.assertIn("table inet pokonet_killswitch", rules)
        self.assertIn("policy drop;", rules)
        self.assertIn('oifname "tun*" accept', rules)
        self.assertIn("ip daddr 198.51.100.10 accept", rules)

    def test_build_hosts_with_blocklist(self) -> None:
        base = "127.0.0.1 localhost\n::1 localhost\n"
        updated = self.helper.build_hosts_with_blocklist(
            base, ["resend.com", "bad;injection.com", "www.example.org"]
        )
        self.assertIn("127.0.0.1 localhost", updated)
        self.assertIn("0.0.0.0 resend.com www.resend.com", updated)
        self.assertIn(":: resend.com www.resend.com", updated)
        self.assertIn("0.0.0.0 www.example.org", updated)
        self.assertNotIn("bad;injection.com", updated)

        # Removing all domains removes the managed section cleanly
        cleared = self.helper.build_hosts_with_blocklist(updated, [])
        self.assertEqual(cleared, base)

    def test_fw_validate_and_build_ufw_args_security(self) -> None:
        args = self.helper.validate_and_build_ufw_args(
            {
                "action": "limit",
                "direction": "in",
                "protocol": "tcp",
                "port": "22",
                "source": "192.168.0.0/16",
                "destination": "any",
                "interface": "eth0",
                "comment": "SSH LAN",
            }
        )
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

        # Reject unknown keys, injections, bad ports, mixed IP versions
        bad_specs = [
            {"action": "allow", "direction": "in", "extra": "evil"},
            {"action": "allow;id", "direction": "in"},
            {"action": "allow", "direction": "in", "port": "22; rm -rf /"},
            {"action": "allow", "direction": "in", "port": "8000:8100", "protocol": "any"},
            {
                "action": "allow",
                "direction": "in",
                "source": "192.0.2.0/24",
                "destination": "2001:db8::1",
            },
            {"action": "allow", "direction": "in", "interface": "eth0;reboot"},
            {"action": "allow", "direction": "in", "comment": "bad$(whoami)"},
        ]
        for bad in bad_specs:
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                self.helper.validate_and_build_ufw_args(bad)

    def test_fw_find_post_add_delete_index_handles_ipv6_shift_and_inplace(self) -> None:
        # Case 1: Editing IPv6 rule #2 by adding an IPv4 rule shifts old v6 rule #2 -> #3
        before = [
            (1, "53/udp ALLOW IN 192.168.0.0/16"),
            (2, "22/tcp (v6) ALLOW IN Anywhere (v6)"),
        ]
        after = [
            (1, "53/udp ALLOW IN 192.168.0.0/16"),
            (2, "2222/tcp ALLOW IN 192.168.0.0/16"),
            (3, "22/tcp (v6) ALLOW IN Anywhere (v6)"),
        ]
        idx = self.helper.find_post_add_delete_index(
            before, after, old_num=2, expected_old_raw="22/tcp (v6) ALLOW IN Anywhere (v6)"
        )
        self.assertEqual(idx, 3)

        # Case 2: UFW updates rule in-place (action changed allow -> limit) -> no delete needed
        after_inplace = [
            (1, "53/udp ALLOW IN 192.168.0.0/16"),
            (2, "22/tcp (v6) LIMIT IN Anywhere (v6)"),
        ]
        idx_inplace = self.helper.find_post_add_delete_index(
            before, after_inplace, old_num=2, expected_old_raw="22/tcp (v6) ALLOW IN Anywhere (v6)"
        )
        self.assertIsNone(idx_inplace)

    def test_fw_delete_and_edit_mocked_safety(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout
        import io
        import json
        import subprocess
        from unittest import mock

        numbered_before = (
            "Status: active\n\n"
            "[ 1] 53/udp                     ALLOW IN    192.168.0.0/16             # PokoNet LAN DNS\n"
            "[ 2] 22/tcp (v6)                ALLOW IN    Anywhere (v6)\n"
        )
        numbered_after = (
            "Status: active\n\n"
            "[ 1] 53/udp                     ALLOW IN    192.168.0.0/16             # PokoNet LAN DNS\n"
            "[ 2] 2222/tcp                   ALLOW IN    192.168.0.0/16\n"
            "[ 3] 22/tcp (v6)                ALLOW IN    Anywhere (v6)\n"
        )

        # 1. Refuses delete when expected_raw mismatches (prevents deleting wrong rule)
        calls: list[list[str]] = []

        def fake_ufw_mismatch(args, timeout=15):
            calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, stdout=numbered_before, stderr="")

        with (
            mock.patch.object(self.helper, "_run_ufw", side_effect=fake_ufw_mismatch),
            redirect_stderr(io.StringIO()),
        ):
            rc = self.helper.cmd_fw_delete("1", "22/tcp LIMIT IN 192.168.0.0/16")
            self.assertEqual(rc, 1)
            self.assertEqual(calls, [["status", "numbered"]])

        # 2. Safe edit: if adding replacement fails, old rule is NEVER deleted
        calls.clear()

        def fake_ufw_add_fail(args, timeout=15):
            calls.append(list(args))
            if args == ["status", "numbered"]:
                return subprocess.CompletedProcess(args, 0, stdout=numbered_before, stderr="")
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="ERROR: bad rule")

        new_json = json.dumps({"action": "allow", "direction": "in", "protocol": "tcp", "port": "2222", "source": "192.168.0.0/16"})
        with (
            mock.patch.object(self.helper, "_run_ufw", side_effect=fake_ufw_add_fail),
            redirect_stderr(io.StringIO()),
        ):
            rc = self.helper.cmd_fw_edit("2", "22/tcp (v6) ALLOW IN Anywhere (v6)", new_json)
            self.assertEqual(rc, 1)
            self.assertFalse(any("delete" in c for c in calls))

        # 3. Safe edit: when add shifts old v6 rule #2 -> #3, deletes #3 (not #2)
        calls.clear()
        status_reads = [numbered_before, numbered_after]

        def fake_ufw_edit_ok(args, timeout=15):
            calls.append(list(args))
            if args == ["status", "numbered"]:
                return subprocess.CompletedProcess(args, 0, stdout=status_reads.pop(0), stderr="")
            return subprocess.CompletedProcess(args, 0, stdout="Rule updated\n", stderr="")

        with (
            mock.patch.object(self.helper, "_run_ufw", side_effect=fake_ufw_edit_ok),
            redirect_stdout(io.StringIO()),
        ):
            rc = self.helper.cmd_fw_edit("2", "22/tcp (v6) ALLOW IN Anywhere (v6)", new_json)
            self.assertEqual(rc, 0)
            self.assertEqual(calls[-1], ["--force", "delete", "3"])

    def test_fw_reset_safe_always_allows_outgoing_before_enable(self) -> None:
        from contextlib import redirect_stdout
        import io
        import subprocess
        from unittest import mock

        calls: list[list[str]] = []

        def fake_ufw(args, timeout=15):
            calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, stdout="ok\n", stderr="")

        with (
            mock.patch.object(self.helper, "_run_ufw", side_effect=fake_ufw),
            redirect_stdout(io.StringIO()),
        ):
            rc = self.helper.cmd_fw_reset_safe("keep")
            self.assertEqual(rc, 0)
            self.assertLess(
                calls.index(["default", "allow", "outgoing"]),
                calls.index(["--force", "enable"]),
            )
            self.assertNotIn(["--force", "reset"], calls)

    def test_read_ufw_conf_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def_f = Path(tmp) / "default_ufw"
            conf_f = Path(tmp) / "ufw.conf"
            def_f.write_text(
                'DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="DROP"\n',
                encoding="utf-8",
            )
            conf_f.write_text("ENABLED=no\nLOGLEVEL=medium\n", encoding="utf-8")
            parsed = self.helper.read_ufw_conf_defaults(default_file=def_f, conf_file=conf_f)
            self.assertEqual(
                parsed,
                {
                    "incoming": "deny",
                    "outgoing": "allow",
                    "routed": "disabled",
                    "logging": "medium",
                },
            )


if __name__ == "__main__":
    unittest.main()
