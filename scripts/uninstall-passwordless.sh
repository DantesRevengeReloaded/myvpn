#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo: sudo $0" >&2
  exit 1
fi

rm -f /etc/sudoers.d/pokonet
rm -f /usr/local/lib/pokonet/pokonet-helper
rm -f /usr/local/lib/pokonet/lan_dns.py
rmdir /usr/local/lib/pokonet 2>/dev/null || true

echo "Removed PokoNet passwordless helper and sudoers rule."
