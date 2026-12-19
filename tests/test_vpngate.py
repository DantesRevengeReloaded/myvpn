"""Unit tests for VPNGate CSV parsing and fastest-server ranking."""

import base64
import unittest

from pokonet.vpngate import parse_vpngate_csv


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


SAMPLE_CSV = "\n".join(
    [
        "*vpn_servers",
        "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64",
        f"vpn-slow,1.2.3.4,100000,120,10000000,Japan,JP,10,50000,100,1000,2weeks,op,,{_b64('client\nremote 1.2.3.4 1194\n')}",
        f"vpn-fast,5.6.7.8,900000,15,250000000,Japan,JP,50,900000,500,9000,2weeks,op,,{_b64('client\nremote 5.6.7.8 443\n')}",
        f"vpn-us,9.8.7.6,500000,-,80000000,United States,US,20,300000,200,5000,2weeks,op,,{_b64('client\nremote 9.8.7.6 1194\n')}",
        "vpn-broken,1.1.1.1,100,10,1000,Japan,JP,1,1,1,1,2weeks,op,,",
        "*",
    ]
)


class TestVpnGate(unittest.TestCase):
    def test_parse_and_rank_servers(self) -> None:
        servers = parse_vpngate_csv(SAMPLE_CSV)
        self.assertEqual(len(servers), 3)
        # Fastest server (250 Mbps, 15ms ping) should rank first
        self.assertEqual(servers[0].hostname, "vpn-fast")
        self.assertEqual(servers[0].country_code, "JP")
        self.assertAlmostEqual(servers[0].speed_mbps, 250.0)
        self.assertEqual(servers[0].ping_ms, 15)
        self.assertIn("remote 5.6.7.8 443", servers[0].ovpn_content)

        # Missing ping "-" should parse as None
        us_server = next(s for s in servers if s.country_code == "US")
        self.assertIsNone(us_server.ping_ms)


if __name__ == "__main__":
    unittest.main()
