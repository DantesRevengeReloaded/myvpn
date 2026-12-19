#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo: sudo $0" >&2
  exit 1
fi

TARGET_USER="${SUDO_USER:-}"
if [[ -z "${TARGET_USER}" || "${TARGET_USER}" == "root" ]]; then
  echo "Could not determine your non-root username from SUDO_USER." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
HELPER_SRC="${SCRIPT_DIR}/pokonet-helper"
LAN_DNS_SRC="${REPO_DIR}/pokonet/lan_dns.py"
HELPER_DST="/usr/local/lib/pokonet/pokonet-helper"
LAN_DNS_DST="/usr/local/lib/pokonet/lan_dns.py"
SUDOERS_FILE="/etc/sudoers.d/pokonet"

echo "Installing hardened helper to ${HELPER_DST} (owned by root:root)..."
# Stop any legacy myvpn background processes and clean up old helper
pkill -f "/usr/local/lib/myvpn/lan_dns.py" 2>/dev/null || true
rm -f /etc/sudoers.d/myvpn /usr/local/lib/myvpn/myvpn-helper /usr/local/lib/myvpn/lan_dns.py
rmdir /usr/local/lib/myvpn 2>/dev/null || true

install -d -o root -g root -m 0755 /usr/local/lib/pokonet
install -o root -g root -m 0755 "${HELPER_SRC}" "${HELPER_DST}"
install -o root -g root -m 0644 "${LAN_DNS_SRC}" "${LAN_DNS_DST}"

# If UFW firewall is active, allow local LAN devices (private RFC1918 only) to reach UDP/53
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  echo "UFW is active — allowing local LAN (192.168.0.0/16) to reach UDP/53..."
  ufw allow in from 192.168.0.0/16 to any port 53 proto udp comment "PokoNet LAN DNS" >/dev/null 2>&1 || true
fi

TMP_SUDOERS="$(mktemp)"
trap 'rm -f "${TMP_SUDOERS}"' EXIT

cat > "${TMP_SUDOERS}" <<EOF
# Allow ${TARGET_USER} to start/stop PokoNet OpenVPN tunnels without a password
# via the root-owned, path-restricted helper only.
${TARGET_USER} ALL=(root) NOPASSWD: ${HELPER_DST} *
EOF

chmod 0440 "${TMP_SUDOERS}"
visudo -cf "${TMP_SUDOERS}"

install -o root -g root -m 0440 "${TMP_SUDOERS}" "${SUDOERS_FILE}"
echo "Success! PokoNet can now connect and disconnect without asking for a password."
echo "To remove this later, run: sudo ${SCRIPT_DIR}/uninstall-passwordless.sh"
