"""Unit tests for Tor Browser detection and launcher."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pokonet.tor_browser import (
    find_tor_browser,
    format_tor_action_label,
    launch_tor_browser,
)


class TestTorBrowser(unittest.TestCase):
    def test_find_tor_browser_detects_pokonet_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            install_dir = Path(tmp) / "tor-browser"
            exe = install_dir / "Browser" / "start-tor-browser"
            exe.parent.mkdir(parents=True)
            exe.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(exe, 0o755)

            found, label = find_tor_browser(install_dir=install_dir)
            self.assertEqual(found, str(exe))
            self.assertEqual(label, "PokoNet Tor Browser")

    def test_launch_tor_browser_passes_detach(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            install_dir = Path(tmp) / "tor-browser"
            exe = install_dir / "Browser" / "start-tor-browser"
            exe.parent.mkdir(parents=True)
            exe.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(exe, 0o755)

            with patch("pokonet.tor_browser.subprocess.Popen") as mock_popen:
                ok, msg = launch_tor_browser(install_dir=install_dir)
                self.assertTrue(ok, msg)
                args, _kwargs = mock_popen.call_args
                self.assertEqual(args[0], [str(exe), "--detach"])

    def test_format_tor_action_label_all_modes(self) -> None:
        self.assertEqual(
            format_tor_action_label(installed=True, tor_over_vpn=True, vpn_connected=True),
            "Launch Tor Browser (over Active VPN)",
        )
        self.assertEqual(
            format_tor_action_label(installed=True, tor_over_vpn=True, vpn_connected=False),
            "Connect VPN & Launch Tor Browser",
        )
        self.assertEqual(
            format_tor_action_label(installed=True, tor_over_vpn=False, vpn_connected=False),
            "Launch Tor Browser (Direct)",
        )
        self.assertEqual(
            format_tor_action_label(installed=False, tor_over_vpn=True, vpn_connected=True),
            "Install & Launch Tor (over Active VPN)",
        )
        self.assertEqual(
            format_tor_action_label(installed=False, tor_over_vpn=True, vpn_connected=False),
            "Install Tor, Connect VPN & Launch",
        )
        self.assertEqual(
            format_tor_action_label(installed=False, tor_over_vpn=False, vpn_connected=False),
            "Install & Launch Tor Browser (Direct)",
        )


if __name__ == "__main__":
    unittest.main()
