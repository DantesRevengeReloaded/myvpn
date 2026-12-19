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


if __name__ == "__main__":
    unittest.main()
