# Custom `.ovpn` Configs (e.g., Proton VPN Free)

Place any `.ovpn` files here (or in `~/.config/pokonet/configs/`) and `pokonet` will automatically detect their country and include them alongside VPNGate servers.

## How to add Proton VPN Free

1. Create a free account at <https://protonvpn.com>.
2. Log in to the Proton VPN web dashboard (`account.protonvpn.com`).
3. Go to **Downloads -> OpenVPN configuration files**:
   - Platform: **GNU/Linux**
   - Protocol: **UDP** (recommended) or **TCP**
   - Select **Country configs** or **Server configs** for the free countries (e.g., US, NL, JP, RO, PL) and download the `.ovpn` files.
4. Copy the downloaded `.ovpn` files into this `configs/` folder (for example, `configs/us-free-01.protonvpn.udp.ovpn`).
5. Go to **Account -> OpenVPN / IKEv2 username** in the Proton VPN dashboard and copy your OpenVPN username and password (these are *different* from your Proton login password).
6. Create `configs/auth.txt` with two lines:
   ```text
   YOUR_OPENVPN_USERNAME
   YOUR_OPENVPN_PASSWORD
   ```
   Then restrict its permissions:
   ```bash
   chmod 600 configs/auth.txt
   ```
7. Run `./bin/pokonet countries --source custom` or open `./bin/pokonet-gui` and filter by **Custom .ovpn**!

> Note: `configs/*.ovpn`, `configs/*.auth`, and `configs/auth.txt` are git-ignored so your credentials are never accidentally committed.
