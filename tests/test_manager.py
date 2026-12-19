"""Unit tests for VpnManager lifecycle, fallback retries, and IP parsing."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pokonet.ip_check import parse_ip_response
from pokonet.manager import VpnManager
from pokonet.models import VpnServer


class TestManagerAndIpCheck(unittest.TestCase):
    def test_parse_ip_response(self) -> None:
        info = parse_ip_response(
            "https://ipinfo.io/json",
            {"ip": "203.0.113.5", "country": "JP", "city": "Tokyo", "org": "AS123 Example"},
        )
        self.assertEqual(info.ip, "203.0.113.5")
        self.assertEqual(info.country_code, "JP")
        self.assertIn("Tokyo", info.format_one_line())

    def test_filter_us_does_not_match_russia(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = VpnManager(run_dir=Path(tmp) / "run", custom_dirs=[])
            us = VpnServer(
                id="vpngate:us1:1.1.1.1",
                source="vpngate",
                hostname="us1",
                ip="1.1.1.1",
                country_name="United States",
                country_code="US",
                ovpn_content="client\n",
            )
            ru = VpnServer(
                id="vpngate:ru1:2.2.2.2",
                source="vpngate",
                hostname="ru1",
                ip="2.2.2.2",
                country_name="Russian Federation",
                country_code="RU",
                ovpn_content="client\n",
            )
            with patch.object(mgr, "list_servers", return_value=[us, ru]):
                matches = mgr.filter_servers_by_country("US")
                self.assertEqual([s.country_code for s in matches], ["US"])

    def test_connect_country_auto_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            mgr = VpnManager(run_dir=run_dir, custom_dirs=[])

            s1 = VpnServer(
                id="vpngate:s1:1.1.1.1",
                source="vpngate",
                hostname="s1",
                ip="1.1.1.1",
                country_name="Japan",
                country_code="JP",
                speed_bps=200_000_000,
                ping_ms=20,
                ovpn_content="client\nremote 1.1.1.1 1194\n",
            )
            s2 = VpnServer(
                id="vpngate:s2:2.2.2.2",
                source="vpngate",
                hostname="s2",
                ip="2.2.2.2",
                country_name="Japan",
                country_code="JP",
                speed_bps=150_000_000,
                ping_ms=25,
                ovpn_content="client\nremote 2.2.2.2 1194\n",
            )

            attempt = {"n": 0}

            def fake_run(cmd, **_kwargs):
                # Only simulate openvpn launch (direct or via pokonet-helper)
                if "/usr/sbin/openvpn" in cmd or "start" in cmd:
                    attempt["n"] += 1
                    mgr.pid_file.write_text("999999\n", encoding="utf-8")
                    if attempt["n"] == 1:
                        mgr.log_file.write_text(
                            "TLS Error: TLS handshake failed\n", encoding="utf-8"
                        )
                    else:
                        mgr.log_file.write_text(
                            "Initialization Sequence Completed\n", encoding="utf-8"
                        )
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with (
                patch.object(mgr, "list_servers", return_value=[s1, s2]),
                patch("pokonet.manager.subprocess.run", side_effect=fake_run),
                patch("pokonet.manager.is_pid_alive", return_value=True),
            ):
                ok, msg, chosen = mgr.connect_country("JP", max_retries=2)
                self.assertTrue(ok, msg)
                self.assertIsNotNone(chosen)
                self.assertEqual(chosen.hostname, "s2")
                self.assertEqual(attempt["n"], 2)
                state = mgr.load_state()
                self.assertTrue(state.connected)
                self.assertEqual(state.pid, 999999)

    def test_pkexec_without_helper_uses_relative_install_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = VpnManager(run_dir=Path(tmp) / "run", custom_dirs=[])
            s1 = VpnServer(
                id="vpngate:s1:1.1.1.1",
                source="vpngate",
                hostname="s1",
                ip="1.1.1.1",
                country_name="Japan",
                country_code="JP",
                ovpn_content="client\nremote 1.1.1.1 1194\n",
            )
            s2 = VpnServer(
                id="vpngate:s2:2.2.2.2",
                source="vpngate",
                hostname="s2",
                ip="2.2.2.2",
                country_name="Japan",
                country_code="JP",
                ovpn_content="client\nremote 2.2.2.2 1194\n",
            )
            logs: list[str] = []
            with (
                patch.object(mgr, "list_servers", return_value=[s1, s2]),
                patch.object(mgr, "_has_passwordless_helper", return_value=False),
                patch.object(mgr, "connect_server", return_value=(False, "failed")) as mock_conn,
            ):
                ok, _msg, chosen = mgr.connect_country(
                    "JP", use_pkexec=True, max_retries=3, on_log=logs.append
                )
                self.assertFalse(ok)
                self.assertIsNone(chosen)
                # Limited to 1 attempt when helper is missing under pkexec
                self.assertEqual(mock_conn.call_count, 1)

            joined = "\n".join(logs)
            self.assertIn("sudo ./scripts/install-passwordless.sh", joined)
            self.assertNotIn("/mnt/", joined)
            self.assertNotIn("/home/", joined)

            # _run_helper should also report the relative command
            with patch.object(mgr, "_has_passwordless_helper", return_value=False):
                ok_h, msg_h = mgr._run_helper(["status"])
                self.assertFalse(ok_h)
                self.assertIn("sudo ./scripts/install-passwordless.sh", msg_h)
                self.assertNotIn("/mnt/", msg_h)


if __name__ == "__main__":
    unittest.main()
