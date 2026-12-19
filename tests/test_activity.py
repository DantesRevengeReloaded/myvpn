"""Unit tests for domain history, ss connection parsing, and LAN intruder watchlist."""

import tempfile
import unittest
from pathlib import Path

from pokonet.activity import (
    DeviceWatchlist,
    DomainHistoryStore,
    parse_resolvectl_monitor_line,
    parse_ss_output,
)


class TestActivityAndWatchlist(unittest.TestCase):
    def test_parse_resolvectl_monitor_line(self) -> None:
        self.assertEqual(
            parse_resolvectl_monitor_line("→ Q: www.youtube.com IN A"),
            ("www.youtube.com", ""),
        )
        self.assertEqual(
            parse_resolvectl_monitor_line("← A: example.com IN A 93.184.216.34"),
            ("example.com", "93.184.216.34"),
        )
        # Ignore reverse-DNS and status lines
        self.assertEqual(
            parse_resolvectl_monitor_line("→ Q: 1.2.168.192.in-addr.arpa IN PTR"),
            (None, ""),
        )
        self.assertEqual(parse_resolvectl_monitor_line("← S: success"), (None, ""))

    def test_domain_history_store_persistence_and_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "history.json"
            store = DomainHistoryStore(path=p)
            store.record("youtube.com", ip="142.250.1.1", timestamp="2026-12-19 01:00:00")
            store.record("youtube.com", ip="142.250.1.2", timestamp="2026-12-19 01:05:00")
            store.record("github.com", ip="140.82.121.4", timestamp="2026-12-19 01:02:00")
            store.save()

            reloaded = DomainHistoryStore(path=p)
            visits = reloaded.list_visits()
            self.assertEqual(len(visits), 2)
            self.assertEqual(visits[0].domain, "youtube.com")
            self.assertEqual(visits[0].hits, 2)
            self.assertEqual(visits[0].last_ip, "142.250.1.2")

            filtered = reloaded.list_visits(search="git")
            self.assertEqual([v.domain for v in filtered], ["github.com"])

    def test_parse_ss_output(self) -> None:
        raw = (
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'tcp   ESTAB 0      0      127.0.0.1:50000    127.0.0.1:8080    users:(("local",pid=10,fd=1))\n'
            'tcp   ESTAB 0      0      192.168.2.16:51234 142.250.1.1:443   users:(("chrome",pid=13488,fd=22))\n'
        )
        conns = parse_ss_output(raw)
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0].process, "chrome")
        self.assertEqual(conns[0].remote_addr, "142.250.1.1")
        self.assertEqual(conns[0].remote_port, "443")

    def test_device_watchlist_intruder_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "known.json"
            wl = DeviceWatchlist(path=p)
            pc = wl.observe("11:22:33:44:55:66", ip="192.168.2.16", auto_trust=True, default_name="This PC")
            unknown = wl.observe("aa:bb:cc:dd:ee:ff", ip="192.168.2.99", auto_trust=False)
            wl.save()

            self.assertTrue(pc.trusted)
            self.assertFalse(unknown.trusted)

            wl.set_trusted("aa:bb:cc:dd:ee:ff", trusted=True, nickname="My Phone")
            reloaded = DeviceWatchlist(path=p)
            dev = reloaded.get("aa:bb:cc:dd:ee:ff")
            self.assertIsNotNone(dev)
            self.assertTrue(dev.trusted)
            self.assertEqual(dev.nickname, "My Phone")


if __name__ == "__main__":
    unittest.main()
