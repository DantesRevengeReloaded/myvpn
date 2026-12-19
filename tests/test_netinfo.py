"""Unit tests for network diagnostics, ping parsing, and LAN neighbor parsing."""

import json
import unittest

from pokonet.netinfo import calc_mbps, format_bytes, parse_ip_neigh, parse_ping_output


class TestNetInfo(unittest.TestCase):
    def test_parse_ping_output_success(self) -> None:
        sample = (
            "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n"
            "3 packets transmitted, 3 received, 0% packet loss, time 402ms\n"
            "rtt min/avg/max/mdev = 11.200/12.500/14.100/1.200 ms\n"
        )
        stats = parse_ping_output("1.1.1.1", sample)
        self.assertTrue(stats.reachable)
        self.assertAlmostEqual(stats.avg_ms, 12.5)
        self.assertAlmostEqual(stats.jitter_ms, 1.2)
        self.assertEqual(stats.packet_loss_pct, 0.0)
        self.assertIn("12.5 ms", stats.format_short())

    def test_parse_ping_output_unreachable(self) -> None:
        sample = "3 packets transmitted, 0 received, 100% packet loss, time 2048ms\n"
        stats = parse_ping_output("192.0.2.1", sample)
        self.assertFalse(stats.reachable)
        self.assertEqual(stats.packet_loss_pct, 100.0)

    def test_parse_ip_neigh_filters_virtual_and_marks_gateway(self) -> None:
        raw = json.dumps(
            [
                {"dst": "192.168.2.1", "dev": "wlo1", "lladdr": "aa:bb:cc:dd:ee:01", "state": ["REACHABLE"]},
                {"dst": "192.168.2.25", "dev": "wlo1", "lladdr": "aa:bb:cc:dd:ee:25", "state": ["STALE"]},
                {"dst": "172.18.0.2", "dev": "br-1234", "lladdr": "02:42:ac:12:00:02", "state": ["REACHABLE"]},
                {"dst": "192.168.2.99", "dev": "wlo1", "state": ["FAILED"]},
            ]
        )
        devs = parse_ip_neigh(
            raw,
            primary_dev="wlo1",
            gateway="192.168.2.1",
            local_ip="192.168.2.16",
            local_mac="11:22:33:44:55:66",
            include_virtual=False,
        )
        ips = [d.ip for d in devs]
        self.assertEqual(ips, ["192.168.2.16", "192.168.2.1", "192.168.2.25"])
        self.assertEqual(devs[0].role, "This PC")
        self.assertEqual(devs[1].role, "Router / Gateway")

    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.0 KB")
        self.assertEqual(format_bytes(5 * 1024 * 1024), "5.0 MB")

    def test_calc_mbps(self) -> None:
        self.assertAlmostEqual(calc_mbps(1_250_000, 1.0), 10.0)
        self.assertEqual(calc_mbps(0, 1.0), 0.0)
        self.assertEqual(calc_mbps(1000, 0.0), 0.0)


if __name__ == "__main__":
    unittest.main()
