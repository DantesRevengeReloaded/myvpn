"""Sanitize .ovpn profiles for OpenVPN 2.7, OpenSSL 3.5, and DNS leak protection."""

from __future__ import annotations

import os
from pathlib import Path

from .models import VpnServer

FALLBACK_DNS_SERVERS = ("1.1.1.1", "9.9.9.9")

# Directives that conflict with OpenVPN 2.7 / dns-updown or could run arbitrary scripts
_STRIP_DIRECTIVES_COMMON = {
    "up",
    "down",
    "ipchange",
    "route-up",
    "route-pre-down",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "auth-user-pass-verify",
    "tls-verify",
    "tls-crypt-v2-verify",
    "plugin",
    "setenv",
    "setenv-safe",
    "dns-updown",
    "script-security",
}

_STRIP_PREFIXES_VPNGATE = (
    "cipher ",
    "comp-lzo",
    "compress",
)


def sanitize_ovpn_content(
    server: VpnServer,
    enable_dns_protection: bool = True,
) -> str:
    """Return OpenVPN 2.7-compatible .ovpn content with DNS leak protection."""
    raw = server.ovpn_content or ""
    if not raw and server.ovpn_path:
        raw = Path(server.ovpn_path).read_text(encoding="utf-8", errors="replace")

    in_block = False
    has_dhcp_dns = False
    has_redirect_gateway = False
    has_auth_user_pass = False
    cleaned_lines: list[str] = []

    for raw_line in raw.splitlines():
        line = raw_line.rstrip("\r\n")
        stripped = line.strip()

        # Preserve inline XML certificate/key blocks untouched
        if stripped.startswith("<") and not stripped.startswith("</"):
            in_block = True
            cleaned_lines.append(line)
            continue
        if stripped.startswith("</"):
            in_block = False
            cleaned_lines.append(line)
            continue
        if in_block:
            cleaned_lines.append(line)
            continue

        lower = stripped.lower()
        first_token = lower.split()[0] if lower else ""

        if first_token in _STRIP_DIRECTIVES_COMMON:
            continue

        if server.source == "vpngate" and any(
            lower.startswith(prefix) for prefix in _STRIP_PREFIXES_VPNGATE
        ):
            continue

        if lower.startswith("dhcp-option dns "):
            has_dhcp_dns = True
        if lower.startswith("redirect-gateway"):
            has_redirect_gateway = True
        if lower.startswith("auth-user-pass"):
            has_auth_user_pass = True
            if server.auth_file:
                cleaned_lines.append(f"auth-user-pass {server.auth_file}")
                continue

        cleaned_lines.append(line)

    injections: list[str] = [
        "",
        "# --- Added by pokonet for OpenVPN 2.7 & DNS leak protection ---",
        "connect-retry-max 2",
        "resolv-retry 10",
    ]

    if not has_redirect_gateway:
        injections.append("redirect-gateway def1")

    if server.source == "vpngate":
        # VPNGate relays commonly use legacy AES-128-CBC and older RSA/SHA1 certs
        injections.extend(
            [
                "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC",
                "data-ciphers-fallback AES-128-CBC",
                "tls-cipher DEFAULT:@SECLEVEL=0",
            ]
        )

    if server.auth_file and not has_auth_user_pass:
        injections.append(f"auth-user-pass {server.auth_file}")

    if enable_dns_protection:
        if not has_dhcp_dns:
            for dns_ip in FALLBACK_DNS_SERVERS:
                injections.append(f"dhcp-option DNS {dns_ip}")

    # Insert directives before the first inline block (<ca>, <cert>, etc.) if present
    # or append at the end (OpenVPN accepts directives anywhere outside blocks).
    return "\n".join(cleaned_lines + injections) + "\n"


def write_sanitized_ovpn(
    server: VpnServer,
    output_path: Path,
    enable_dns_protection: bool = True,
) -> Path:
    """Write sanitized .ovpn profile with restricted permissions (0600)."""
    content = sanitize_ovpn_content(
        server, enable_dns_protection=enable_dns_protection
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content, encoding="utf-8")
    os.chmod(output_path, 0o600)
    return output_path
