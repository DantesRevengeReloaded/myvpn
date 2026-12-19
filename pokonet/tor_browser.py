"""Official Tor Browser detection, installation, and launcher for PokoNet."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Callable

TOR_DOWNLOADS_JSON = (
    "https://aus1.torproject.org/torbrowser/update_3/release/downloads.json"
)
POKONET_TOR_DIR = Path.home() / ".local" / "share" / "pokonet" / "tor-browser"

ProgressCallback = Callable[[str], None]


def find_tor_browser(install_dir: Path = POKONET_TOR_DIR) -> tuple[str | None, str]:
    """Locate an existing Tor Browser executable.

    Returns (command_path_or_none, source_description).
    """
    candidates = [
        (install_dir / "Browser" / "start-tor-browser", "PokoNet Tor Browser"),
        (
            Path.home()
            / ".local"
            / "share"
            / "torbrowser"
            / "tbb"
            / "x86_64"
            / "tor-browser"
            / "Browser"
            / "start-tor-browser",
            "System torbrowser-launcher",
        ),
        (
            Path.home() / "tor-browser" / "Browser" / "start-tor-browser",
            "Home tor-browser",
        ),
        (
            Path("/opt/tor-browser/Browser/start-tor-browser"),
            "/opt/tor-browser",
        ),
    ]
    for path, label in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return str(path), label

    launcher = shutil.which("torbrowser-launcher")
    if launcher:
        return launcher, "torbrowser-launcher"

    return None, "Not installed"


def fetch_latest_tor_download_info(timeout: float = 10.0) -> tuple[str, str]:
    """Fetch (version, linux_x86_64_tarball_url) from Tor Project's official API."""
    req = urllib.request.Request(
        TOR_DOWNLOADS_JSON,
        headers={"User-Agent": "pokonet/0.1 (Ubuntu Linux)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))

    version = str(data.get("version") or "").strip()
    url = (
        data.get("downloads", {})
        .get("linux-x86_64", {})
        .get("ALL", {})
        .get("binary")
    )
    if not version or not url:
        raise RuntimeError("Could not parse Linux x86_64 download URL from Tor Project.")
    return version, str(url)


def install_tor_browser(
    install_dir: Path = POKONET_TOR_DIR,
    on_progress: ProgressCallback | None = None,
) -> tuple[bool, str]:
    """Download and extract the official Linux x86_64 Tor Browser into user space."""
    progress = on_progress or (lambda _msg: None)
    try:
        progress("Checking latest official Tor Browser release...")
        version, url = fetch_latest_tor_download_info()
        progress(f"Downloading Tor Browser {version} from torproject.org...")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive_path = tmp_path / f"tor-browser-{version}.tar.xz"

            req = urllib.request.Request(
                url, headers={"User-Agent": "pokonet/0.1 (Ubuntu Linux)"}
            )
            with urllib.request.urlopen(req, timeout=60) as resp, open(
                archive_path, "wb"
            ) as out_f:
                total = int(resp.headers.get("Content-Length") or 0)
                downloaded = 0
                last_pct = -1
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    out_f.write(chunk)
                    downloaded += len(chunk)
                    if total > 0:
                        pct = int((downloaded * 100) / total)
                        if pct >= last_pct + 5 or pct == 100:
                            last_pct = pct
                            mb_done = downloaded / (1024 * 1024)
                            mb_tot = total / (1024 * 1024)
                            progress(
                                f"Downloading Tor Browser {version}: {pct}% ({mb_done:.1f} / {mb_tot:.1f} MB)"
                            )

            progress("Extracting Tor Browser (this takes a few seconds)...")
            extract_root = tmp_path / "extracted"
            extract_root.mkdir()
            with tarfile.open(archive_path, "r:xz") as tf:
                tf.extractall(extract_root, filter="data")

            extracted_dir = extract_root / "tor-browser"
            if not extracted_dir.is_dir():
                # Fallback: pick first directory containing Browser/start-tor-browser
                found = next(
                    (
                        p.parent.parent
                        for p in extract_root.rglob("start-tor-browser")
                        if p.is_file()
                    ),
                    None,
                )
                if not found:
                    return False, "Extracted archive did not contain start-tor-browser."
                extracted_dir = found

            install_dir.parent.mkdir(parents=True, exist_ok=True)
            if install_dir.exists():
                shutil.rmtree(install_dir)
            shutil.move(str(extracted_dir), str(install_dir))

        exe = install_dir / "Browser" / "start-tor-browser"
        if not exe.is_file():
            return False, f"Installation finished but {exe} was not found."
        os.chmod(exe, 0o755)
        progress(f"Tor Browser {version} installed cleanly!")
        return True, f"Tor Browser {version} installed to {install_dir}"
    except Exception as exc:
        return False, f"Tor Browser installation failed: {exc}"


def launch_tor_browser(install_dir: Path = POKONET_TOR_DIR) -> tuple[bool, str]:
    """Launch Tor Browser detached in the background."""
    exe, label = find_tor_browser(install_dir=install_dir)
    if not exe:
        return False, "Tor Browser is not installed yet."

    cmd = [exe]
    if exe.endswith("start-tor-browser"):
        cmd.append("--detach")

    try:
        subprocess.Popen(
            cmd,
            cwd=str(Path(exe).parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True, f"Launched Tor Browser ({label})."
    except OSError as exc:
        return False, f"Failed to launch Tor Browser: {exc}"


def format_tor_action_label(
    installed: bool,
    tor_over_vpn: bool,
    vpn_connected: bool,
) -> str:
    """Return a clear button label describing the exact VPN + Tor launch action."""
    if tor_over_vpn:
        if installed:
            return (
                "Launch Tor Browser (over Active VPN)"
                if vpn_connected
                else "Connect VPN & Launch Tor Browser"
            )
        return (
            "Install & Launch Tor (over Active VPN)"
            if vpn_connected
            else "Install Tor, Connect VPN & Launch"
        )
    return (
        "Launch Tor Browser (Direct)"
        if installed
        else "Install & Launch Tor Browser (Direct)"
    )
