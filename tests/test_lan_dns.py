"""Unit tests for LAN DNS packet parsing and per-device domain history."""

import tempfile
import unittest
from pathlib import Path

from pokonet.lan_dns import LanDomainHistoryStore, parse_dns_question_domain


def _make_dns_query(domain: str) -> bytes:
    header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")
    ) + b"\x00"
    qtype_qclass = b"\x00\x01\x00\x01"
    return header + qname + qtype_qclass


class TestLanDns(unittest.TestCase):
    def test_parse_dns_question_domain(self) -> None:
        self.assertEqual(
            parse_dns_question_domain(_make_dns_query("www.youtube.com")),
            "www.youtube.com",
        )
        self.assertEqual(
            parse_dns_question_domain(_make_dns_query("API.SmartHome.IO")),
            "api.smarthome.io",
        )
        # Ignore .local / .arpa / malformed packets
        self.assertIsNone(parse_dns_question_domain(_make_dns_query("printer.local")))
        self.assertIsNone(parse_dns_question_domain(_make_dns_query("1.2.168.192.in-addr.arpa")))
        self.assertIsNone(parse_dns_question_domain(b"\x00\x01\x02"))

    def test_lan_domain_history_store_per_device(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "lan_history.json"
            store = LanDomainHistoryStore(path=p)
            store.record("192.168.2.25", "instagram.com", timestamp="2026-12-19 01:10:00")
            store.record("192.168.2.25", "instagram.com", timestamp="2026-12-19 01:12:00")
            store.record("192.168.2.40", "api.tuya.com", timestamp="2026-12-19 01:11:00")
            store.save()

            reloaded = LanDomainHistoryStore(path=p)
            all_visits = reloaded.list_visits()
            self.assertEqual(len(all_visits), 2)
            self.assertEqual(all_visits[0].client_ip, "192.168.2.25")
            self.assertEqual(all_visits[0].hits, 2)

            phone_only = reloaded.list_visits(client_ip="192.168.2.25")
            self.assertEqual([v.domain for v in phone_only], ["instagram.com"])

            iot_only = reloaded.list_visits(client_ip="192.168.2.40")
            self.assertEqual([v.domain for v in iot_only], ["api.tuya.com"])


if __name__ == "__main__":
    unittest.main()
