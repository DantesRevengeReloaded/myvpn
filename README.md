# PokoNet — Free Multi-Country VPN Client for Ubuntu

A lightweight, zero-extra-dependency Python 3 OpenVPN client for Ubuntu that lets you connect through servers in different countries for free via both a **CLI (with interactive menu)** and a **native GTK 3 Desktop GUI**.

## Features
- **Zero-signup countries via VPNGate**: Automatically fetches live public OpenVPN relays across dozens of countries (`https://www.vpngate.net/api/iphone/`) with a 10-minute local cache.
- **Custom `.ovpn` support (e.g., Proton VPN Free)**: Drop `.ovpn` profiles and optional `auth.txt` credentials into `configs/` or `~/.config/pokonet/configs/` (see [configs/README.md](configs/README.md)).
- **Auto-select fastest server + fallback**: Ranks servers by speed, ping, score, and uptime, and automatically tries the next fastest server if a relay times out.
- **Public IP & country verification**: Displays your public IP, country, and ISP before and after connecting/disconnecting.
- **DNS leak protection**: Configures OpenVPN 2.7's `dns-updown force` (`resolvectl` / `systemd-resolved`) and tunnel fallback DNS (`1.1.1.1`, `9.9.9.9`) so DNS queries route through `tun0` and restore cleanly on disconnect.
- **CLI + GTK 3 Desktop GUI**: Uses `sudo` in the terminal and Ubuntu's native `pkexec` password prompt in the GUI.

## Quick Start

### Interactive CLI Menu
```bash
./bin/pokonet
```

### Direct CLI Commands
```bash
# Check current status and public IP/country
./bin/pokonet status

# List available countries (sorted by server count & top speed)
./bin/pokonet countries

# List fastest servers in a specific country
./bin/pokonet servers JP

# Connect to the fastest server in Japan (auto-fallback enabled)
./bin/pokonet connect JP

# Connect using only custom .ovpn configs (e.g., Proton VPN Free)
./bin/pokonet connect US --source custom

# Disconnect and restore original IP & DNS
./bin/pokonet disconnect
```

### Desktop GUI
```bash
./bin/pokonet-gui
# or:
./bin/pokonet gui
```

## Optional: Add `pokonet` to your PATH
From the repository root:
```bash
mkdir -p ~/.local/bin
ln -sf "$(pwd)/bin/pokonet" ~/.local/bin/pokonet
ln -sf "$(pwd)/bin/pokonet-gui" ~/.local/bin/pokonet-gui
```

### Desktop Launcher
Copy `pokonet.desktop.example` to `pokonet.desktop` (git-ignored) or `~/.local/share/applications/pokonet.desktop` and replace `/path/to/pokonet` with your local clone path.

## Privacy Note
- **VPNGate** relays are volunteer-run academic servers: great for free, zero-signup country switching, but not a strict no-logs privacy service.
- For stronger privacy at $0 cost, download **Proton VPN Free** OpenVPN configs and place them in `configs/` (see [configs/README.md](configs/README.md)).

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```
