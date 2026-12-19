"""Unit tests for OpenVPN 2.7 sanitization and DNS leak protection."""

import unittest

from pokonet.models import VpnServer
from pokonet.ovpn_sanitizer import sanitize_ovpn_content


class TestOvpnSanitizer(unittest.TestCase):
    def test_vpngate_legacy_ciphers_and_dns_protection(self) -> None:
        srv = VpnServer(
            id="vpngate:test:1.2.3.4",
            source="vpngate",
            hostname="test",
            ip="1.2.3.4",
            country_name="Japan",
            country_code="JP",
            ovpn_content="client\nremote 1.2.3.4 1194\ncipher AES-128-CBC\ncomp-lzo\n",
        )
        out = sanitize_ovpn_content(srv, enable_dns_protection=True)
        self.assertNotIn("comp-lzo", out)
        self.assertNotIn("\ncipher AES-128-CBC\n", out)
        self.assertIn("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC", out)
        self.assertIn("data-ciphers-fallback AES-128-CBC", out)
        self.assertIn("tls-cipher DEFAULT:@SECLEVEL=0", out)
        self.assertNotIn("script-security", out)
        self.assertNotIn("dns-updown", out)
        self.assertIn("dhcp-option DNS 1.1.1.1", out)
        self.assertIn("redirect-gateway def1", out)

    def test_custom_proton_preserves_modern_ciphers_and_injects_auth(self) -> None:
        srv = VpnServer(
            id="custom:us-free",
            source="custom",
            hostname="us-free",
            ip="198.51.100.10",
            country_name="United States",
            country_code="US",
            ovpn_content=(
                "client\nremote 198.51.100.10 1194\n"
                "cipher AES-256-GCM\n"
                "up /etc/openvpn/update-resolv-conf\n"
                "down /etc/openvpn/update-resolv-conf\n"
                "auth-user-pass\n"
            ),
            auth_file="/tmp/auth.txt",
        )
        out = sanitize_ovpn_content(srv, enable_dns_protection=True)
        self.assertIn("cipher AES-256-GCM", out)
        self.assertNotIn("tls-cipher DEFAULT:@SECLEVEL=0", out)
        self.assertNotIn("update-resolv-conf", out)
        self.assertIn("auth-user-pass /tmp/auth.txt", out)
        self.assertIn("dhcp-option DNS 1.1.1.1", out)


if __name__ == "__main__":
    unittest.main()
