"""Unit tests for PokoNet Network Hub features: MAC vendor, AdBlock, ports, Wi-Fi."""

import tempfile
import unittest
from pathlib import Path

from pokonet.lan_dns import BlocklistManager, build_nxdomain_response
from pokonet.mac_vendor import lookup_mac_vendor
from pokonet.netinfo import parse_listening_ports, parse_wifi_scan


class TestNetworkHubFeatures(unittest.TestCase):
    def test_mac_vendor_lookup_and_randomized(self) -> None:
        # Locally administered bit (second hex digit '2') -> randomized private MAC
        self.assertEqual(lookup_mac_vendor("02:00:00:00:00:01"), "Private / Randomized MAC")
        # Well-known IEEE OUI (00:00:0C -> Cisco) should return a non-empty string
        self.assertTrue(len(lookup_mac_vendor("00:00:0c:00:00:01")) > 0)

    def test_blocklist_adblock_custom_and_whitelist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "blocklist.json"
            bl = BlocklistManager(path=p)
            self.assertFalse(bl.is_blocked("doubleclick.net"))

            bl.set_adblock(True)
            self.assertTrue(bl.is_blocked("doubleclick.net"))
            self.assertTrue(bl.is_blocked("stats.g.doubleclick.net"))
            self.assertFalse(bl.is_blocked("wikipedia.org"))

            # Custom block
            bl.block_domain("example-distraction.com")
            self.assertTrue(bl.is_blocked("sub.example-distraction.com"))

            # Whitelist overrides built-in adblock
            bl.unblock_domain("doubleclick.net")
            self.assertFalse(bl.is_blocked("doubleclick.net"))

    def test_build_nxdomain_response(self) -> None:
        query = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x07example\x03com\x00\x00\x01\x00\x01"
        resp = build_nxdomain_response(query)
        self.assertEqual(resp[:2], b"\xab\xcd")
        # QR=1 (0x80) and RCODE=3 (NXDOMAIN -> 0x03)
        self.assertEqual(resp[2] & 0x80, 0x80)
        self.assertEqual(resp[3] & 0x0F, 3)

    def test_parse_listening_ports(self) -> None:
        raw = (
            "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'udp   UNCONN 0      0      127.0.0.53%lo:53   0.0.0.0:*         users:(("systemd-resolve",pid=500,fd=12))\n'
            'tcp   LISTEN 0      128    0.0.0.0:8080       0.0.0.0:*         users:(("python3",pid=900,fd=4))\n'
        )
        ports = parse_listening_ports(raw)
        self.assertEqual(len(ports), 2)
        # Exposed to LAN sorts first
        self.assertEqual(ports[0].port, "8080")
        self.assertEqual(ports[0].exposure, "Exposed to LAN")
        self.assertEqual(ports[1].port, "53")
        self.assertEqual(ports[1].exposure, "Local Only (Safe)")

    def test_parse_wifi_scan(self) -> None:
        raw = (
            " :Neighbor:6:2437 MHz:130 Mbit/s:70:WPA2\n"
            "*:MyHome_5G:40:5200 MHz:1170 Mbit/s:62:WPA2\n"
        )
        nets = parse_wifi_scan(raw)
        self.assertEqual(len(nets), 2)
        self.assertTrue(nets[0].in_use)
        self.assertEqual(nets[0].ssid, "MyHome_5G")
        self.assertEqual(nets[0].band, "5 GHz")
        self.assertEqual(nets[1].band, "2.4 GHz")


if __name__ == "__main__":
    unittest.main()
