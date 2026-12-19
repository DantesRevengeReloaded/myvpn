"""Unit tests for custom .ovpn discovery and country inference."""

import tempfile
import unittest
from pathlib import Path

from pokonet.custom_configs import infer_country_from_filename, load_custom_servers


class TestCustomConfigs(unittest.TestCase):
    def test_infer_country_from_filename(self) -> None:
        self.assertEqual(
            infer_country_from_filename("us-free-01.protonvpn.udp.ovpn"),
            ("US", "United States"),
        )
        self.assertEqual(
            infer_country_from_filename("nl-free-12.protonvpn.tcp.ovpn"),
            ("NL", "Netherlands"),
        )
        self.assertEqual(
            infer_country_from_filename("JP_Tokyo_01.ovpn"),
            ("JP", "Japan"),
        )
        self.assertEqual(
            infer_country_from_filename("germany-frankfurt.ovpn"),
            ("DE", "Germany"),
        )
        self.assertEqual(
            infer_country_from_filename("my-office-vpn.ovpn"),
            ("CU", "Custom"),
        )

    def test_load_custom_servers_with_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ovpn = root / "us-free-01.protonvpn.udp.ovpn"
            ovpn.write_text("client\nremote 198.51.100.10 1194\n", encoding="utf-8")
            auth = root / "auth.txt"
            auth.write_text("user\npass\n", encoding="utf-8")

            servers = load_custom_servers([root])
            self.assertEqual(len(servers), 1)
            srv = servers[0]
            self.assertEqual(srv.source, "custom")
            self.assertEqual(srv.country_code, "US")
            self.assertEqual(srv.ip, "198.51.100.10")
            self.assertEqual(srv.auth_file, str(auth))
            self.assertEqual(srv.privacy_tier, "no-logs")
            self.assertIn("Proton VPN", srv.log_policy)


if __name__ == "__main__":
    unittest.main()
