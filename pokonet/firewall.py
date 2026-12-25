"""Firewall data models, strict validation, UFW command builders, and Phase 1 preview controller.

This module contains pure, side-effect-free firewall logic so that:
- Phase 1 (Frontend Preview) lets the user inspect and exercise every firewall control
  in the GTK GUI without touching the live system firewall.
- Phase 2 (Backend Integration) can reuse the exact same data models, strict validators,
  conflict detectors, and UFW argument builders via the hardened `pokonet-helper`.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
from typing import Any, Callable, Literal
import uuid

from .manager import INSTALL_HELPER_CMD, PASSWORDLESS_HELPER

DEFAULT_BACKUP_DIR = Path.home() / ".local" / "share" / "pokonet" / "firewall-backups"
HelperRunner = Callable[[list[str]], tuple[int, str, str]]

RuleAction = Literal["allow", "deny", "reject", "limit"]
RuleDirection = Literal["in", "out"]
RuleProtocol = Literal["any", "tcp", "udp"]
PolicyValue = Literal["allow", "deny", "reject", "disabled"]
LoggingLevel = Literal["off", "low", "medium", "high", "full"]

VALID_ACTIONS = ("allow", "deny", "reject", "limit")
VALID_DIRECTIONS = ("in", "out")
VALID_PROTOCOLS = ("any", "tcp", "udp")
VALID_INCOMING_POLICIES = ("deny", "reject", "allow")
VALID_OUTGOING_POLICIES = ("allow", "deny", "reject")
VALID_ROUTED_POLICIES = ("disabled", "deny", "allow", "reject")
VALID_LOGGING_LEVELS = ("off", "low", "medium", "high", "full")

# Strict regexes to prevent command/argument injection
_PORT_SINGLE_RE = re.compile(r"^[0-9]{1,5}$")
_PORT_RANGE_RE = re.compile(r"^([0-9]{1,5}):([0-9]{1,5})$")
_IFACE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")
_COMMENT_RE = re.compile(r"^[a-zA-Z0-9 _.,:/()+-]{0,80}$")

# Ports that deserve an extra confirmation warning when deleted or blocked
PROTECTED_RULE_PORTS = {"22", "53"}
PROTECTED_COMMENT_KEYWORDS = ("pokonet", "ssh", "lan dns")


@dataclass
class FirewallRule:
    """Structured representation of a single UFW firewall rule."""

    action: str = "allow"  # allow | deny | reject | limit
    direction: str = "in"  # in | out
    protocol: str = "tcp"  # any | tcp | udp
    port: str = ""  # "", "22", "8000:8100"
    source: str = "any"  # "any" or IP/CIDR
    destination: str = "any"  # "any" or IP/CIDR
    interface: str = ""  # "" or iface name (e.g. "tun0", "eth0")
    comment: str = ""
    rule_id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    number: int = 0  # 1-based display/UFW index
    ip_version: str = "both"  # "v4" | "v6" | "both"
    raw_spec: str = ""  # Exact raw UFW rule body (used to verify deletes/edits)
    is_app_profile: bool = False  # True if rule targets a UFW app profile name

    def normalized(self) -> "FirewallRule":
        """Return a trimmed, normalized copy of this rule."""
        port = self.port.strip()
        if port.lower() == "any":
            port = ""
        src = self.source.strip() or "any"
        if src.lower() in ("any", "anywhere", "0.0.0.0/0", "::/0"):
            src = "any"
        dst = self.destination.strip() or "any"
        if dst.lower() in ("any", "anywhere", "0.0.0.0/0", "::/0"):
            dst = "any"
        return FirewallRule(
            action=self.action.strip().lower(),
            direction=self.direction.strip().lower(),
            protocol=self.protocol.strip().lower() or "any",
            port=port,
            source=src,
            destination=dst,
            interface=self.interface.strip(),
            comment=self.comment.strip(),
            rule_id=self.rule_id,
            number=self.number,
            ip_version=self.ip_version.strip().lower() or "both",
            raw_spec=self.raw_spec,
            is_app_profile=self.is_app_profile,
        )

    def to_helper_dict(self) -> dict[str, str]:
        """Serialize strictly validated rule fields for pokonet-helper JSON args."""
        r = self.normalized()
        return {
            "action": r.action,
            "direction": r.direction,
            "protocol": r.protocol,
            "port": r.port,
            "source": r.source,
            "destination": r.destination,
            "interface": r.interface,
            "comment": r.comment,
        }

    @property
    def is_protected(self) -> bool:
        """True if deleting/altering this rule may disrupt SSH or PokoNet LAN DNS."""
        comment_low = self.comment.lower()
        if any(kw in comment_low for kw in PROTECTED_COMMENT_KEYWORDS):
            return True
        return self.port.strip() in PROTECTED_RULE_PORTS and self.action in (
            "allow",
            "limit",
        )

    @property
    def display_port(self) -> str:
        return self.port if self.port else "Any"

    @property
    def display_source(self) -> str:
        return "Anywhere" if self.source == "any" else self.source

    @property
    def display_destination(self) -> str:
        return "Anywhere" if self.destination == "any" else self.destination

    @property
    def display_interface(self) -> str:
        return self.interface if self.interface else "Any"


@dataclass
class FirewallGuardrails:
    """User-configurable safety guardrails for firewall mutations."""

    warn_risky_policies: bool = True
    warn_protected_rules: bool = True
    auto_revert_seconds: int = 15  # Dead-man's switch timeout for Phase 2 risky changes
    auto_revert_enabled: bool = True
    backup_before_apply: bool = True


@dataclass
class FirewallStatus:
    """Snapshot of the firewall state for rendering in the GUI."""

    backend: str = "ufw"
    preview_mode: bool = True
    enabled: bool = True
    default_incoming: str = "deny"
    default_outgoing: str = "allow"
    default_routed: str = "disabled"
    logging_level: str = "low"
    rules: list[FirewallRule] = field(default_factory=list)
    active_profile: str = "desktop_safe"
    killswitch_active: bool = False
    ufw_installed: bool = True
    helper_ready: bool = True
    helper_message: str = ""


@dataclass(frozen=True)
class FirewallProfile:
    """Named safe baseline profile."""

    profile_id: str
    label: str
    description: str
    enabled: bool
    default_incoming: str
    default_outgoing: str
    default_routed: str
    logging_level: str


FIREWALL_PROFILES: tuple[FirewallProfile, ...] = (
    FirewallProfile(
        profile_id="desktop_safe",
        label="Desktop Safe (Recommended)",
        description="Blocks unsolicited incoming connections, allows all normal outgoing traffic, low logging.",
        enabled=True,
        default_incoming="deny",
        default_outgoing="allow",
        default_routed="disabled",
        logging_level="low",
    ),
    FirewallProfile(
        profile_id="home_lan",
        label="Home / LAN Friendly",
        description="Desktop Safe defaults with quick LAN service visibility (keeps LAN DNS / local services working).",
        enabled=True,
        default_incoming="deny",
        default_outgoing="allow",
        default_routed="disabled",
        logging_level="low",
    ),
    FirewallProfile(
        profile_id="public_wifi",
        label="Strict Public Wi-Fi",
        description="Blocks all unsolicited incoming traffic with medium logging; warns on any public Anywhere inbound allow rules.",
        enabled=True,
        default_incoming="deny",
        default_outgoing="allow",
        default_routed="disabled",
        logging_level="medium",
    ),
)

PROFILE_BY_ID: dict[str, FirewallProfile] = {p.profile_id: p for p in FIREWALL_PROFILES}


@dataclass(frozen=True)
class RuleTemplate:
    """Common service presets for the Add/Edit Rule dialog."""

    template_id: str
    label: str
    action: str
    direction: str
    protocol: str
    port: str
    source: str
    destination: str
    comment: str


RULE_TEMPLATES: tuple[RuleTemplate, ...] = (
    RuleTemplate("custom", "Custom Rule", "allow", "in", "tcp", "", "any", "any", ""),
    RuleTemplate(
        "ssh_lan",
        "SSH — LAN Only (Rate-Limited)",
        "limit",
        "in",
        "tcp",
        "22",
        "192.168.0.0/16",
        "any",
        "SSH (LAN only)",
    ),
    RuleTemplate(
        "pokonet_lan_dns",
        "PokoNet LAN DNS (UDP/53, LAN Only)",
        "allow",
        "in",
        "udp",
        "53",
        "192.168.0.0/16",
        "any",
        "PokoNet LAN DNS",
    ),
    RuleTemplate(
        "http",
        "HTTP Web Server (80/tcp)",
        "allow",
        "in",
        "tcp",
        "80",
        "any",
        "any",
        "HTTP",
    ),
    RuleTemplate(
        "https",
        "HTTPS Web Server (443/tcp)",
        "allow",
        "in",
        "tcp",
        "443",
        "any",
        "any",
        "HTTPS",
    ),
    RuleTemplate(
        "local_dev",
        "Local Dev Server (8000/tcp, LAN Only)",
        "allow",
        "in",
        "tcp",
        "8000",
        "192.168.0.0/16",
        "any",
        "Local dev server",
    ),
    RuleTemplate(
        "mdns",
        "mDNS / Local Discovery (5353/udp, LAN Only)",
        "allow",
        "in",
        "udp",
        "5353",
        "192.168.0.0/16",
        "any",
        "mDNS local discovery",
    ),
    RuleTemplate(
        "kdeconnect",
        "KDE Connect / GSConnect (1714:1764/tcp, LAN Only)",
        "allow",
        "in",
        "tcp",
        "1714:1764",
        "192.168.0.0/16",
        "any",
        "KDE Connect",
    ),
    RuleTemplate(
        "samba_lan",
        "Samba File Sharing (445/tcp, LAN Only)",
        "allow",
        "in",
        "tcp",
        "445",
        "192.168.0.0/16",
        "any",
        "Samba (LAN only)",
    ),
)

TEMPLATE_BY_ID: dict[str, RuleTemplate] = {t.template_id: t for t in RULE_TEMPLATES}


def _validate_port_spec(port: str, protocol: str) -> list[str]:
    errors: list[str] = []
    if not port:
        return errors

    if _PORT_SINGLE_RE.fullmatch(port):
        num = int(port)
        if not (1 <= num <= 65535):
            errors.append("Port number must be between 1 and 65535.")
        return errors

    m = _PORT_RANGE_RE.fullmatch(port)
    if m:
        start, end = int(m.group(1)), int(m.group(2))
        if not (1 <= start <= 65535 and 1 <= end <= 65535):
            errors.append("Port range values must be between 1 and 65535.")
        elif start >= end:
            errors.append("Port range start must be smaller than end (e.g. 8000:8100).")
        if protocol == "any":
            errors.append(
                "UFW requires specifying TCP or UDP (not 'any') when using a port range."
            )
        return errors

    errors.append("Port must be a single port (e.g. 22) or range (e.g. 8000:8100).")
    return errors


def _validate_ip_or_cidr(value: str, label: str) -> tuple[list[str], int | None]:
    """Validate 'any' or an IPv4/IPv6 address or CIDR network. Returns (errors, ip_version)."""
    if value == "any":
        return [], None
    try:
        net = ipaddress.ip_network(value, strict=False)
        return [], net.version
    except ValueError:
        return [
            f"{label} must be 'any', an IP address (e.g. 192.0.2.10), or a CIDR subnet (e.g. 192.168.0.0/16)."
        ], None


def validate_rule(rule: FirewallRule) -> tuple[list[str], list[str]]:
    """Strictly validate a FirewallRule.

    Returns:
        (errors, warnings):
        - `errors`: hard validation failures that must block applying/saving.
        - `warnings`: safety warnings the user should review before confirming.
    """
    r = rule.normalized()
    errors: list[str] = []
    warnings: list[str] = []

    if r.action not in VALID_ACTIONS:
        errors.append(f"Invalid action '{r.action}'. Must be one of: {', '.join(VALID_ACTIONS)}.")

    if r.direction not in VALID_DIRECTIONS:
        errors.append(f"Invalid direction '{r.direction}'. Must be 'in' or 'out'.")

    if r.protocol not in VALID_PROTOCOLS:
        errors.append(f"Invalid protocol '{r.protocol}'. Must be 'any', 'tcp', or 'udp'.")

    errors.extend(_validate_port_spec(r.port, r.protocol))

    src_errs, src_ver = _validate_ip_or_cidr(r.source, "Source")
    dst_errs, dst_ver = _validate_ip_or_cidr(r.destination, "Destination")
    errors.extend(src_errs)
    errors.extend(dst_errs)

    if src_ver and dst_ver and src_ver != dst_ver:
        errors.append(
            f"Source is IPv{src_ver} while Destination is IPv{dst_ver}; both must use the same IP version."
        )

    if r.interface and not _IFACE_RE.fullmatch(r.interface):
        errors.append(
            "Interface name must be 1-15 alphanumeric characters (letters, digits, '.', '_', '-')."
        )

    if r.comment and not _COMMENT_RE.fullmatch(r.comment):
        errors.append(
            "Comment contains unsupported characters (allowed: letters, numbers, spaces, _ . , : / ( ) + -; max 80 chars)."
        )

    # Disallow completely blank wildcard rule with no target specificity unless intended
    if (
        not r.port
        and r.source == "any"
        and r.destination == "any"
        and not r.interface
    ):
        if r.action in ("deny", "reject") and r.direction == "out":
            warnings.append(
                "HIGH RISK: Blocking ALL outgoing traffic to Anywhere will cut off internet, DNS, and VPN!"
            )
        elif r.action == "allow" and r.direction == "in":
            warnings.append(
                "HIGH RISK: Allowing ALL incoming traffic from Anywhere exposes every local service!"
            )
        else:
            warnings.append(
                "This rule matches ALL ports and ALL addresses (consider narrowing by port or subnet)."
            )

    if r.action == "limit" and r.protocol == "udp":
        warnings.append(
            "UFW 'limit' is mainly designed for TCP connections (like SSH); verify UDP rate limiting is intended."
        )

    if r.action == "allow" and r.direction == "in" and r.source == "any" and r.port:
        if r.port in ("22", "53", "445", "3389", "5900"):
            warnings.append(
                f"Port {r.port} is sensitive — consider restricting Source to your LAN (e.g. 192.168.0.0/16) instead of Anywhere."
            )

    if r.action in ("deny", "reject") and r.direction == "out" and r.port in ("53", "67", "68"):
        warnings.append(
            f"Blocking outbound port {r.port} can break DNS resolution or DHCP network connectivity."
        )

    return errors, warnings


def validate_default_policies(
    incoming: str, outgoing: str, routed: str
) -> tuple[list[str], list[str]]:
    """Validate default UFW policies and surface high-risk lockout warnings."""
    errors: list[str] = []
    warnings: list[str] = []

    if incoming not in VALID_INCOMING_POLICIES:
        errors.append(f"Invalid incoming default policy: {incoming}")
    if outgoing not in VALID_OUTGOING_POLICIES:
        errors.append(f"Invalid outgoing default policy: {outgoing}")
    if routed not in VALID_ROUTED_POLICIES:
        errors.append(f"Invalid routed default policy: {routed}")

    if outgoing in ("deny", "reject"):
        warnings.append(
            "LOCKOUT RISK: Setting Default Outgoing to Deny/Reject blocks internet, DNS, and VPN tunnels "
            "unless explicit outbound allow rules exist first!"
        )
    if incoming == "allow":
        warnings.append(
            "SECURITY RISK: Setting Default Incoming to Allow exposes all listening services on this PC."
        )
    if routed == "allow":
        warnings.append(
            "Allowing routed/forwarded traffic by default is usually only needed on routers or Docker/VPN gateways."
        )

    return errors, warnings


def detect_duplicate_or_conflict(
    candidate: FirewallRule,
    existing_rules: list[FirewallRule],
    ignore_rule_id: str | None = None,
) -> list[str]:
    """Check whether `candidate` duplicates or conflicts with an existing rule."""
    c = candidate.normalized()
    warnings: list[str] = []
    for r in existing_rules:
        if ignore_rule_id and r.rule_id == ignore_rule_id:
            continue
        rn = r.normalized()
        same_match = (
            rn.direction == c.direction
            and rn.protocol == c.protocol
            and rn.port == c.port
            and rn.source == c.source
            and rn.destination == c.destination
            and rn.interface == c.interface
        )
        if not same_match:
            continue
        if rn.action == c.action:
            warnings.append(
                f"Duplicate of existing rule #{rn.number} ({rn.action.upper()} {rn.direction.upper()} {rn.display_port})."
            )
        else:
            warnings.append(
                f"Conflicts with existing rule #{rn.number} ({rn.action.upper()} vs {c.action.upper()} on {rn.display_port}); "
                "earlier rules win in UFW!"
            )
    return warnings


def build_ufw_rule_args(rule: FirewallRule) -> list[str]:
    """Build the exact argument list for `ufw <args...>` (no shell invocation)."""
    r = rule.normalized()
    args: list[str] = [r.action, r.direction]

    if r.interface:
        args.extend(["on", r.interface])

    if r.protocol != "any":
        args.extend(["proto", r.protocol])

    args.extend(["from", r.source])
    args.extend(["to", r.destination])

    if r.port:
        args.extend(["port", r.port])

    if r.comment:
        args.extend(["comment", r.comment])

    return args


def format_ufw_command(args: list[str]) -> str:
    """Format a safe human-readable preview of a UFW command."""
    return "ufw " + " ".join(shlex.quote(a) for a in args)


def _seed_preview_rules() -> list[FirewallRule]:
    """Seed realistic, non-sensitive rules for Phase 1 Frontend Preview mode."""
    rules = [
        FirewallRule(
            action="allow",
            direction="in",
            protocol="udp",
            port="53",
            source="192.168.0.0/16",
            destination="any",
            comment="PokoNet LAN DNS",
        ),
        FirewallRule(
            action="limit",
            direction="in",
            protocol="tcp",
            port="22",
            source="192.168.0.0/16",
            destination="any",
            comment="SSH (LAN only)",
        ),
        FirewallRule(
            action="deny",
            direction="in",
            protocol="tcp",
            port="445",
            source="any",
            destination="any",
            comment="Block SMB from untrusted networks",
        ),
    ]
    for idx, rule in enumerate(rules, start=1):
        rule.number = idx
    return rules


class PreviewFirewallController:
    """Phase 1 in-memory Firewall controller — NEVER touches the host firewall.

    Implements the same interface that Phase 2's LiveFirewallController will provide,
    while logging exact planned `ufw` commands and supporting safe undo/reset.
    """

    def __init__(self, guardrails: FirewallGuardrails | None = None) -> None:
        self.guardrails = guardrails or FirewallGuardrails()
        self._status = FirewallStatus(
            backend="ufw",
            preview_mode=True,
            enabled=True,
            default_incoming="deny",
            default_outgoing="allow",
            default_routed="disabled",
            logging_level="low",
            rules=_seed_preview_rules(),
            active_profile="desktop_safe",
            killswitch_active=False,
        )
        self._undo_stack: list[FirewallStatus] = []
        self._command_log: list[str] = [
            f"[{self._ts()}] [PREVIEW MODE] Loaded simulated UFW state (live system firewall untouched)."
        ]

    @staticmethod
    def _ts() -> str:
        return time.strftime("%H:%M:%S")

    def _log(self, text: str) -> None:
        self._command_log.append(f"[{self._ts()}] {text}")
        if len(self._command_log) > 200:
            self._command_log = self._command_log[-200:]

    def _push_undo(self) -> None:
        self._undo_stack.append(deepcopy(self._status))
        if len(self._undo_stack) > 25:
            self._undo_stack.pop(0)

    def _renumber_rules(self) -> None:
        for idx, r in enumerate(self._status.rules, start=1):
            r.number = idx

    def can_undo(self) -> bool:
        return bool(self._undo_stack)

    def get_command_log(self) -> list[str]:
        return list(self._command_log)

    def get_status(self, killswitch_active: bool = False) -> FirewallStatus:
        snap = deepcopy(self._status)
        snap.killswitch_active = killswitch_active
        return snap

    def set_enabled(self, enabled: bool) -> tuple[bool, str]:
        if self._status.enabled == enabled:
            state_txt = "enabled" if enabled else "disabled"
            return True, f"Firewall is already {state_txt} (preview)."
        self._push_undo()
        self._status.enabled = enabled
        cmd = "ufw --force enable" if enabled else "ufw disable"
        self._log(f"[PREVIEW] {cmd}")
        return True, f"Preview: Firewall {'ENABLED' if enabled else 'DISABLED'} ({cmd})"

    def set_defaults(
        self, incoming: str, outgoing: str, routed: str, logging_level: str
    ) -> tuple[bool, str]:
        errs, _warns = validate_default_policies(incoming, outgoing, routed)
        if logging_level not in VALID_LOGGING_LEVELS:
            errs.append(f"Invalid logging level: {logging_level}")
        if errs:
            return False, "; ".join(errs)

        self._push_undo()
        cmds: list[str] = []
        if self._status.default_incoming != incoming:
            self._status.default_incoming = incoming
            cmds.append(f"ufw default {incoming} incoming")
        if self._status.default_outgoing != outgoing:
            self._status.default_outgoing = outgoing
            cmds.append(f"ufw default {outgoing} outgoing")
        if self._status.default_routed != routed:
            self._status.default_routed = routed
            if routed != "disabled":
                cmds.append(f"ufw default {routed} routed")
            else:
                cmds.append("ufw default deny routed")
        if self._status.logging_level != logging_level:
            self._status.logging_level = logging_level
            cmds.append(f"ufw logging {logging_level}")

        self._status.active_profile = "custom"
        for c in cmds:
            self._log(f"[PREVIEW] {c}")
        if not cmds:
            return True, "No policy changes to apply."
        return True, f"Preview: Applied {len(cmds)} policy/logging update(s)."

    def apply_profile(self, profile_id: str) -> tuple[bool, str]:
        profile = PROFILE_BY_ID.get(profile_id)
        if not profile:
            return False, f"Unknown profile: {profile_id}"
        self._push_undo()
        self._status.enabled = profile.enabled
        self._status.default_incoming = profile.default_incoming
        self._status.default_outgoing = profile.default_outgoing
        self._status.default_routed = profile.default_routed
        self._status.logging_level = profile.logging_level
        self._status.active_profile = profile.profile_id
        self._log(
            f"[PREVIEW] Profile '{profile.label}': "
            f"ufw default {profile.default_incoming} incoming && "
            f"ufw default {profile.default_outgoing} outgoing && "
            f"ufw logging {profile.logging_level} && ufw --force enable"
        )
        return True, f"Preview: Applied profile '{profile.label}'."

    def add_rule(self, rule: FirewallRule) -> tuple[bool, str]:
        norm = rule.normalized()
        errs, _warns = validate_rule(norm)
        if errs:
            return False, "; ".join(errs)
        self._push_undo()
        self._status.rules.append(norm)
        self._renumber_rules()
        cmd = format_ufw_command(build_ufw_rule_args(norm))
        self._log(f"[PREVIEW] {cmd}")
        return True, f"Preview: Added rule #{norm.number} ({cmd})"

    def update_rule(self, rule_id: str, updated: FirewallRule) -> tuple[bool, str]:
        norm = updated.normalized()
        errs, _warns = validate_rule(norm)
        if errs:
            return False, "; ".join(errs)

        target_idx = next(
            (i for i, r in enumerate(self._status.rules) if r.rule_id == rule_id),
            None,
        )
        if target_idx is None:
            return False, "Rule not found."

        self._push_undo()
        old = self._status.rules[target_idx]
        norm.rule_id = old.rule_id
        self._status.rules[target_idx] = norm
        self._renumber_rules()
        del_cmd = f"ufw --force delete {old.number}"
        add_cmd = format_ufw_command(build_ufw_rule_args(norm))
        self._log(f"[PREVIEW] Edit rule #{old.number}: {del_cmd} && {add_cmd}")
        return True, f"Preview: Updated rule #{norm.number} ({add_cmd})"

    def delete_rule(self, rule_id: str) -> tuple[bool, str]:
        target_idx = next(
            (i for i, r in enumerate(self._status.rules) if r.rule_id == rule_id),
            None,
        )
        if target_idx is None:
            return False, "Rule not found."

        self._push_undo()
        removed = self._status.rules.pop(target_idx)
        self._renumber_rules()
        cmd = f"ufw --force delete {removed.number}"
        self._log(f"[PREVIEW] {cmd}  # was: {format_ufw_command(build_ufw_rule_args(removed))}")
        return True, f"Preview: Deleted rule #{removed.number}."

    def restore_safe_defaults(self, keep_rules: bool = True) -> tuple[bool, str]:
        self._push_undo()
        self._status.enabled = True
        self._status.default_incoming = "deny"
        self._status.default_outgoing = "allow"
        self._status.default_routed = "disabled"
        self._status.logging_level = "low"
        self._status.active_profile = "desktop_safe"
        if not keep_rules:
            self._status.rules = _seed_preview_rules()
            self._renumber_rules()
            self._log(
                "[PREVIEW] ufw --force reset && ufw default deny incoming && "
                "ufw default allow outgoing && ufw logging low && ufw --force enable"
            )
            return True, "Preview: Restored safe defaults and reset simulated rules."
        self._log(
            "[PREVIEW] ufw default deny incoming && ufw default allow outgoing && "
            "ufw logging low && ufw --force enable (existing rules preserved)"
        )
        return True, "Preview: Restored safe default policies (existing rules preserved)."

    def undo_last_change(self) -> tuple[bool, str]:
        if not self._undo_stack:
            return False, "Nothing to undo."
        self._status = self._undo_stack.pop()
        self._renumber_rules()
        self._log("[PREVIEW] Undid last simulated firewall change.")
        return True, "Preview: Reverted last change."


# ----------------------------------------------------------------------
# Phase 2: UFW Output Parsers, Snapshot Backup & LiveFirewallController
# ----------------------------------------------------------------------

_UFW_NUMBERED_RE = re.compile(r"^\[\s*(\d+)\]\s+(.*)$")
_UFW_ACTION_RE = re.compile(
    r"^(.*?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)(?:\s+(.*))?$"
)
_UFW_ATTRIB_RE = re.compile(r"\s+\((?:out|log|log-all|log,\s*out|log-all,\s*out)\)\s*$")
_UFW_DEFAULT_LINE_RE = re.compile(
    r"Default:\s*(\w+)\s*\(incoming\),\s*(\w+)\s*\(outgoing\),\s*(\w+)\s*\(routed\)",
    re.IGNORECASE,
)
_UFW_LOGGING_LINE_RE = re.compile(r"Logging:\s*(off|on\s*\((\w+)\))", re.IGNORECASE)
_UFW_PORT_PROTO_RE = re.compile(r"^([0-9]+(?::[0-9]+)?)(?:/(tcp|udp))?$", re.IGNORECASE)


def _norm_ws(text: str) -> str:
    return " ".join(text.strip().split())


def _rule_fingerprint_id(number: int, raw_spec: str) -> str:
    digest = hashlib.sha256(_norm_ws(raw_spec).encode("utf-8")).hexdigest()[:8]
    return f"ufw-{number}-{digest}"


def _extract_iface(part: str) -> tuple[str, str]:
    """Extract trailing `on <iface>` from a UFW To/From column."""
    m = re.search(r"\s+on\s+([a-zA-Z0-9._-]+)\s*$", part)
    if not m:
        return part.strip(), ""
    return part[: m.start()].strip(), m.group(1).strip()


def _parse_ufw_endpoint(part: str) -> tuple[str, str, str, bool, bool]:
    """Parse a UFW To or From endpoint string.

    Returns (addr, port, proto, is_v6, is_app_profile).
    """
    text = part.strip()
    is_v6 = "(v6)" in text
    text = text.replace("(v6)", "").strip()

    # Strip verbose app-profile annotation like "22/tcp (OpenSSH)"
    app_paren = re.search(r"\s+\(([^()]+)\)\s*$", text)
    if app_paren:
        text = text[: app_paren.start()].strip()

    if not text or text.lower() == "anywhere":
        return "any", "", "any", is_v6, False

    if text.lower().startswith("anywhere/"):
        proto = text.split("/", 1)[1].strip().lower()
        return "any", "", (proto if proto in VALID_PROTOCOLS else "any"), is_v6, False

    tokens = text.split()
    if len(tokens) == 1:
        tok = tokens[0]
        # Could be port/proto (e.g. "22/tcp", "53/udp", "8000:8100/tcp", "80")
        m_port = _UFW_PORT_PROTO_RE.fullmatch(tok)
        if m_port:
            return (
                "any",
                m_port.group(1),
                (m_port.group(2) or "any").lower(),
                is_v6,
                False,
            )
        # Could be IP/CIDR with optional /tcp or /udp suffix? Careful: CIDR has /prefixlen!
        addr_part = tok
        proto = "any"
        if "/" in tok:
            base, tail = tok.rsplit("/", 1)
            if tail.lower() in ("tcp", "udp"):
                addr_part = base
                proto = tail.lower()
        try:
            net = ipaddress.ip_network(addr_part, strict=False)
            return addr_part, "", proto, (is_v6 or net.version == 6), False
        except ValueError:
            # Named app profile (e.g. "OpenSSH")
            return "any", tok, "any", is_v6, True

    if len(tokens) >= 2:
        # Usually "<ip/cidr> <port[/proto]>" (e.g. "192.0.2.10 8080/tcp")
        first, rest = tokens[0], " ".join(tokens[1:])
        try:
            net = ipaddress.ip_network(first, strict=False)
            m_port = _UFW_PORT_PROTO_RE.fullmatch(rest)
            if m_port:
                return (
                    first,
                    m_port.group(1),
                    (m_port.group(2) or "any").lower(),
                    (is_v6 or net.version == 6),
                    False,
                )
            return first, rest, "any", (is_v6 or net.version == 6), True
        except ValueError:
            # Multi-word application profile (e.g. "Nginx Full")
            return "any", text, "any", is_v6, True

    return "any", text, "any", is_v6, True


def parse_ufw_status_verbose(output: str) -> dict[str, Any]:
    """Parse `ufw status verbose` (with LC_ALL=C) into structured status fields."""
    result: dict[str, Any] = {
        "enabled": False,
        "incoming": None,
        "outgoing": None,
        "routed": None,
        "logging": None,
    }
    for raw_line in output.splitlines():
        line = raw_line.strip()
        low = line.lower()
        if low == "status: active":
            result["enabled"] = True
        elif low == "status: inactive":
            result["enabled"] = False
        else:
            m_def = _UFW_DEFAULT_LINE_RE.search(line)
            if m_def:
                result["incoming"] = m_def.group(1).lower()
                result["outgoing"] = m_def.group(2).lower()
                result["routed"] = m_def.group(3).lower()
                continue
            m_log = _UFW_LOGGING_LINE_RE.search(line)
            if m_log:
                if m_log.group(1).lower() == "off":
                    result["logging"] = "off"
                elif m_log.group(2):
                    result["logging"] = m_log.group(2).lower()
    return result


def parse_ufw_numbered_rules(output: str) -> list[FirewallRule]:
    """Parse `ufw status numbered` output into structured FirewallRule objects."""
    rules: list[FirewallRule] = []
    for raw_line in output.splitlines():
        m_num = _UFW_NUMBERED_RE.match(raw_line.strip())
        if not m_num:
            continue
        number = int(m_num.group(1))
        raw_body = m_num.group(2).strip()

        # Split optional trailing comment (" # ...")
        comment = ""
        body_no_comment = raw_body
        if " # " in raw_body:
            body_no_comment, comment = raw_body.split(" # ", 1)
            body_no_comment = body_no_comment.rstrip()
            comment = comment.strip()

        m_act = _UFW_ACTION_RE.match(body_no_comment)
        if not m_act:
            continue

        to_raw = m_act.group(1).strip()
        action = m_act.group(2).lower()
        direction = m_act.group(3).lower()  # in | out | fwd
        from_raw = (m_act.group(4) or "Anywhere").strip()
        from_raw = _UFW_ATTRIB_RE.sub("", from_raw).strip()

        to_clean, to_iface = _extract_iface(to_raw)
        from_clean, from_iface = _extract_iface(from_raw)
        iface = to_iface or from_iface

        dst_addr, dst_port, dst_proto, dst_v6, dst_app = _parse_ufw_endpoint(to_clean)
        src_addr, src_port, src_proto, src_v6, src_app = _parse_ufw_endpoint(from_clean)

        port = dst_port or src_port
        proto = dst_proto if dst_proto != "any" else src_proto
        ip_version = "v6" if (dst_v6 or src_v6) else "v4"
        is_app = dst_app or src_app

        rule = FirewallRule(
            action=action,
            direction=direction,
            protocol=proto,
            port=port,
            source=src_addr,
            destination=dst_addr,
            interface=iface,
            comment=comment,
            rule_id=_rule_fingerprint_id(number, raw_body),
            number=number,
            ip_version=ip_version,
            raw_spec=raw_body,
            is_app_profile=is_app,
        )
        rules.append(rule)
    return rules


def parse_ufw_added_rules(output: str) -> list[FirewallRule]:
    """Parse `ufw show added` fallback lines (used when UFW is inactive)."""
    rules: list[FirewallRule] = []
    idx = 0
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line.startswith("ufw "):
            continue
        idx += 1
        try:
            tokens = shlex.split(line)[1:]
        except ValueError:
            continue
        if not tokens:
            continue

        direction = "in"
        if tokens[0] == "route":
            direction = "fwd"
            tokens = tokens[1:]
        if not tokens or tokens[0].lower() not in VALID_ACTIONS:
            continue
        action = tokens[0].lower()
        i = 1
        protocol = "any"
        port = ""
        source = "any"
        destination = "any"
        interface = ""
        comment = ""

        # Simple shorthand like `ufw allow 22/tcp` or full `ufw allow in proto tcp from ... to ... port ...`
        while i < len(tokens):
            tok = tokens[i]
            low = tok.lower()
            if low in ("in", "out") and direction != "fwd":
                direction = low
                i += 1
            elif low == "on" and i + 1 < len(tokens):
                interface = tokens[i + 1]
                i += 2
            elif low == "proto" and i + 1 < len(tokens):
                protocol = tokens[i + 1].lower()
                i += 2
            elif low == "from" and i + 1 < len(tokens):
                source = tokens[i + 1]
                i += 2
            elif low == "to" and i + 1 < len(tokens):
                destination = tokens[i + 1]
                i += 2
            elif low == "port" and i + 1 < len(tokens):
                port = tokens[i + 1]
                i += 2
            elif low == "comment" and i + 1 < len(tokens):
                comment = tokens[i + 1]
                i += 2
            else:
                m_p = _UFW_PORT_PROTO_RE.fullmatch(tok)
                if m_p and not port:
                    port = m_p.group(1)
                    if m_p.group(2):
                        protocol = m_p.group(2).lower()
                elif not port:
                    port = tok
                i += 1

        rules.append(
            FirewallRule(
                action=action,
                direction=direction,
                protocol=protocol if protocol in VALID_PROTOCOLS else "any",
                port=port,
                source=source,
                destination=destination,
                interface=interface,
                comment=comment,
                rule_id=_rule_fingerprint_id(idx, line),
                number=idx,
                ip_version="both",
                raw_spec=line,
                is_app_profile=bool(port and not _UFW_PORT_PROTO_RE.fullmatch(port)),
            )
        )
    return rules


def parse_ufw_helper_payload(
    payload: dict[str, Any], killswitch_active: bool = False
) -> FirewallStatus:
    """Convert JSON output from `pokonet-helper fw-status` into a FirewallStatus."""
    if not payload.get("ufw_installed", True):
        return FirewallStatus(
            backend="ufw",
            preview_mode=False,
            enabled=False,
            ufw_installed=False,
            helper_ready=False,
            helper_message="UFW is not installed on this system (install with: sudo apt install ufw).",
            killswitch_active=killswitch_active,
        )

    conf_defaults = payload.get("conf_defaults") or {}
    parsed_v = parse_ufw_status_verbose(str(payload.get("status_verbose") or ""))
    enabled = bool(payload.get("enabled", parsed_v["enabled"]))

    incoming = parsed_v["incoming"] or conf_defaults.get("incoming") or "deny"
    outgoing = parsed_v["outgoing"] or conf_defaults.get("outgoing") or "allow"
    routed = parsed_v["routed"] or conf_defaults.get("routed") or "disabled"
    logging_level = parsed_v["logging"] or conf_defaults.get("logging") or "low"

    if enabled:
        rules = parse_ufw_numbered_rules(str(payload.get("status_numbered") or ""))
    else:
        rules = parse_ufw_added_rules(str(payload.get("show_added") or ""))

    active_profile = "custom"
    if enabled and incoming == "deny" and outgoing == "allow" and routed in ("disabled", "deny"):
        if logging_level == "low":
            active_profile = "desktop_safe"
        elif logging_level == "medium":
            active_profile = "public_wifi"

    return FirewallStatus(
        backend="ufw",
        preview_mode=False,
        enabled=enabled,
        default_incoming=incoming if incoming in VALID_INCOMING_POLICIES else "deny",
        default_outgoing=outgoing if outgoing in VALID_OUTGOING_POLICIES else "allow",
        default_routed=routed if routed in VALID_ROUTED_POLICIES else "disabled",
        logging_level=logging_level if logging_level in VALID_LOGGING_LEVELS else "low",
        rules=rules,
        active_profile=active_profile,
        killswitch_active=killswitch_active,
        ufw_installed=True,
        helper_ready=True,
        helper_message="",
    )


def save_firewall_snapshot(
    label: str,
    payload: dict[str, Any] | None,
    backup_dir: Path = DEFAULT_BACKUP_DIR,
    keep_last: int = 20,
) -> Path | None:
    """Persist a pre-change UFW snapshot outside the repo for safe audit & recovery."""
    if not payload:
        return None
    try:
        backup_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(backup_dir, 0o700)
        except OSError:
            pass
        safe_label = re.sub(r"[^a-zA-Z0-9_-]+", "_", label).strip("_")[:32] or "change"
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = backup_dir / f"ufw-snapshot-{stamp}-{safe_label}.json"
        record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "label": label,
            "payload": payload,
        }
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

        # Prune oldest snapshots beyond keep_last
        snaps = sorted(backup_dir.glob("ufw-snapshot-*.json"))
        for old in snaps[:-keep_last]:
            try:
                old.unlink()
            except OSError:
                pass
        return path
    except OSError:
        return None


@dataclass
class _LiveUndoStep:
    description: str
    rollback: Callable[[], tuple[bool, str]]


class LiveFirewallController:
    """Phase 2 Live Firewall controller backed by hardened `pokonet-helper` -> UFW."""

    def __init__(
        self,
        guardrails: FirewallGuardrails | None = None,
        helper_runner: HelperRunner | None = None,
        backup_dir: Path = DEFAULT_BACKUP_DIR,
    ) -> None:
        self.guardrails = guardrails or FirewallGuardrails()
        self._helper_runner = helper_runner
        self._backup_dir = backup_dir
        self._last_payload: dict[str, Any] | None = None
        self._last_status: FirewallStatus | None = None
        self._undo_stack: list[_LiveUndoStep] = []
        self._command_log: list[str] = [
            f"[{self._ts()}] [LIVE MODE] Ready to query UFW via hardened pokonet-helper."
        ]

    @staticmethod
    def _ts() -> str:
        return time.strftime("%H:%M:%S")

    def _log(self, text: str) -> None:
        self._command_log.append(f"[{self._ts()}] {text}")
        if len(self._command_log) > 200:
            self._command_log = self._command_log[-200:]

    def _push_undo(self, desc: str, fn: Callable[[], tuple[bool, str]]) -> None:
        self._undo_stack.append(_LiveUndoStep(description=desc, rollback=fn))
        if len(self._undo_stack) > 20:
            self._undo_stack.pop(0)

    def can_undo(self) -> bool:
        return bool(self._undo_stack)

    def get_command_log(self) -> list[str]:
        return list(self._command_log)

    def _run_helper(self, args: list[str]) -> tuple[int, str, str]:
        if self._helper_runner is not None:
            return self._helper_runner(args)
        if not (PASSWORDLESS_HELPER.is_file() and os.access(PASSWORDLESS_HELPER, os.X_OK)):
            return (
                127,
                "",
                f"Passwordless helper not installed. Run: {INSTALL_HELPER_CMD}",
            )
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
        cmd = prefix + [str(PASSWORDLESS_HELPER)] + args
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
            )
            return proc.returncode, proc.stdout or "", proc.stderr or ""
        except Exception as exc:
            return 1, "", str(exc)

    def _snapshot_if_enabled(self, label: str) -> None:
        if self.guardrails.backup_before_apply and self._last_payload:
            path = save_firewall_snapshot(
                label, self._last_payload, backup_dir=self._backup_dir
            )
            if path is not None:
                self._log(f"[BACKUP] Saved snapshot: {path.name}")

    def get_status(self, killswitch_active: bool = False) -> FirewallStatus:
        rc, out, err = self._run_helper(["fw-status"])
        if rc == 127:
            return FirewallStatus(
                preview_mode=False,
                enabled=False,
                helper_ready=False,
                helper_message=err.strip()
                or f"Passwordless helper not installed. Run: {INSTALL_HELPER_CMD}",
                killswitch_active=killswitch_active,
            )
        if rc == 2 and "invalid arguments" in (err or "").lower():
            return FirewallStatus(
                preview_mode=False,
                enabled=False,
                helper_ready=False,
                helper_message=(
                    "Installed pokonet-helper is outdated and does not include firewall support yet. "
                    f"Run once in terminal: {INSTALL_HELPER_CMD}"
                ),
                killswitch_active=killswitch_active,
            )
        if rc != 0:
            return FirewallStatus(
                preview_mode=False,
                enabled=False,
                helper_ready=False,
                helper_message=(err or out or f"Helper failed (exit {rc}).").strip(),
                killswitch_active=killswitch_active,
            )

        try:
            payload = json.loads(out)
        except json.JSONDecodeError as exc:
            return FirewallStatus(
                preview_mode=False,
                enabled=False,
                helper_ready=False,
                helper_message=f"Invalid JSON from pokonet-helper fw-status: {exc}",
                killswitch_active=killswitch_active,
            )

        status = parse_ufw_helper_payload(payload, killswitch_active=killswitch_active)
        self._last_payload = payload
        self._last_status = status
        return deepcopy(status)

    def _ensure_cached_status(self) -> FirewallStatus:
        if self._last_status is None:
            return self.get_status()
        return self._last_status

    def set_enabled(self, enabled: bool) -> tuple[bool, str]:
        prev = self._ensure_cached_status()
        if not prev.helper_ready:
            return False, prev.helper_message
        if prev.enabled == enabled:
            return True, f"Firewall is already {'enabled' if enabled else 'disabled'}."

        self._snapshot_if_enabled("enable" if enabled else "disable")
        subcmd = "fw-enable" if enabled else "fw-disable"
        rc, out, err = self._run_helper([subcmd])
        if rc != 0:
            msg = (err or out or f"{subcmd} failed").strip()
            self._log(f"[ERROR] {subcmd}: {msg}")
            return False, msg

        cmd_txt = "ufw --force enable" if enabled else "ufw disable"
        self._log(f"[APPLIED] {cmd_txt}")
        was_enabled = prev.enabled

        def _revert() -> tuple[bool, str]:
            r_sub = "fw-enable" if was_enabled else "fw-disable"
            r_rc, r_out, r_err = self._run_helper([r_sub])
            if r_rc != 0:
                return False, (r_err or r_out or f"Revert {r_sub} failed").strip()
            self._log(f"[REVERTED] {'ufw --force enable' if was_enabled else 'ufw disable'}")
            return True, f"Reverted firewall to {'ENABLED' if was_enabled else 'DISABLED'}."

        self._push_undo(f"Revert {cmd_txt}", _revert)
        return True, (out or f"Firewall {'ENABLED' if enabled else 'DISABLED'}.").strip()

    def set_defaults(
        self, incoming: str, outgoing: str, routed: str, logging_level: str
    ) -> tuple[bool, str]:
        errs, _warns = validate_default_policies(incoming, outgoing, routed)
        if logging_level not in VALID_LOGGING_LEVELS:
            errs.append(f"Invalid logging level: {logging_level}")
        if errs:
            return False, "; ".join(errs)

        prev = self._ensure_cached_status()
        if not prev.helper_ready:
            return False, prev.helper_message

        actions: list[tuple[list[str], str]] = []
        revert_actions: list[tuple[list[str], str]] = []

        if prev.default_incoming != incoming:
            actions.append((["fw-default", "incoming", incoming], f"ufw default {incoming} incoming"))
            revert_actions.append((["fw-default", "incoming", prev.default_incoming], f"ufw default {prev.default_incoming} incoming"))
        if prev.default_outgoing != outgoing:
            actions.append((["fw-default", "outgoing", outgoing], f"ufw default {outgoing} outgoing"))
            revert_actions.append((["fw-default", "outgoing", prev.default_outgoing], f"ufw default {prev.default_outgoing} outgoing"))
        if prev.default_routed != routed:
            target_r = "deny" if routed == "disabled" else routed
            prev_r = "deny" if prev.default_routed == "disabled" else prev.default_routed
            actions.append((["fw-default", "routed", target_r], f"ufw default {target_r} routed"))
            revert_actions.append((["fw-default", "routed", prev_r], f"ufw default {prev_r} routed"))
        if prev.logging_level != logging_level:
            actions.append((["fw-logging", logging_level], f"ufw logging {logging_level}"))
            revert_actions.append((["fw-logging", prev.logging_level], f"ufw logging {prev.logging_level}"))

        if not actions:
            return True, "No policy changes to apply."

        self._snapshot_if_enabled("policies")
        for helper_args, preview_cmd in actions:
            rc, out, err = self._run_helper(helper_args)
            if rc != 0:
                msg = (err or out or f"Failed: {preview_cmd}").strip()
                self._log(f"[ERROR] {preview_cmd}: {msg}")
                return False, msg
            self._log(f"[APPLIED] {preview_cmd}")

        def _revert() -> tuple[bool, str]:
            for r_args, r_cmd in revert_actions:
                r_rc, r_out, r_err = self._run_helper(r_args)
                if r_rc != 0:
                    return False, (r_err or r_out or f"Revert failed: {r_cmd}").strip()
                self._log(f"[REVERTED] {r_cmd}")
            return True, "Reverted default policies & logging."

        self._push_undo("Revert default policies/logging", _revert)
        return True, f"Applied {len(actions)} policy/logging update(s)."

    def apply_profile(self, profile_id: str) -> tuple[bool, str]:
        profile = PROFILE_BY_ID.get(profile_id)
        if not profile:
            return False, f"Unknown profile: {profile_id}"

        prev = self._ensure_cached_status()
        if not prev.helper_ready:
            return False, prev.helper_message

        self._snapshot_if_enabled(f"profile_{profile_id}")
        # Always set outgoing=allow BEFORE enabling so lockout is impossible
        steps: list[tuple[list[str], str]] = [
            (["fw-default", "incoming", profile.default_incoming], f"ufw default {profile.default_incoming} incoming"),
            (["fw-default", "outgoing", profile.default_outgoing], f"ufw default {profile.default_outgoing} outgoing"),
            (["fw-logging", profile.logging_level], f"ufw logging {profile.logging_level}"),
        ]
        if profile.enabled and not prev.enabled:
            steps.append((["fw-enable"], "ufw --force enable"))

        for h_args, p_cmd in steps:
            rc, out, err = self._run_helper(h_args)
            if rc != 0:
                msg = (err or out or f"Profile step failed: {p_cmd}").strip()
                self._log(f"[ERROR] {p_cmd}: {msg}")
                return False, msg
            self._log(f"[APPLIED] {p_cmd}")

        prev_snap = deepcopy(prev)

        def _revert() -> tuple[bool, str]:
            r_steps = [
                (["fw-default", "incoming", prev_snap.default_incoming], f"ufw default {prev_snap.default_incoming} incoming"),
                (["fw-default", "outgoing", prev_snap.default_outgoing], f"ufw default {prev_snap.default_outgoing} outgoing"),
                (["fw-logging", prev_snap.logging_level], f"ufw logging {prev_snap.logging_level}"),
            ]
            if not prev_snap.enabled:
                r_steps.append((["fw-disable"], "ufw disable"))
            for r_args, r_cmd in r_steps:
                r_rc, r_out, r_err = self._run_helper(r_args)
                if r_rc != 0:
                    return False, (r_err or r_out or f"Revert failed: {r_cmd}").strip()
                self._log(f"[REVERTED] {r_cmd}")
            return True, f"Reverted profile '{profile.label}'."

        self._push_undo(f"Revert profile {profile.label}", _revert)
        return True, f"Applied profile '{profile.label}'."

    def add_rule(self, rule: FirewallRule) -> tuple[bool, str]:
        norm = rule.normalized()
        errs, _warns = validate_rule(norm)
        if errs:
            return False, "; ".join(errs)

        prev = self.get_status()
        if not prev.helper_ready:
            return False, prev.helper_message
        before_raws = [_norm_ws(r.raw_spec) for r in prev.rules]

        self._snapshot_if_enabled("add_rule")
        payload_json = json.dumps(norm.to_helper_dict())
        rc, out, err = self._run_helper(["fw-add", payload_json])
        cmd_preview = format_ufw_command(build_ufw_rule_args(norm))
        if rc != 0:
            msg = (err or out or "Failed to add rule").strip()
            self._log(f"[ERROR] {cmd_preview}: {msg}")
            return False, msg

        self._log(f"[APPLIED] {cmd_preview}")

        # Refresh immediately to capture the exact rule(s) added (handles v4+v6 dual adds)
        after = self.get_status()
        added_raws: list[str] = []
        remaining_before = list(before_raws)
        for r in after.rules:
            nr = _norm_ws(r.raw_spec)
            if nr in remaining_before:
                remaining_before.remove(nr)
            else:
                added_raws.append(r.raw_spec)

        if after.enabled and added_raws:
            def _revert() -> tuple[bool, str]:
                cur = self.get_status()
                # Delete matched added rules in reverse order so indices never shift
                to_del = [
                    r for r in cur.rules if _norm_ws(r.raw_spec) in {_norm_ws(x) for x in added_raws}
                ]
                for r in sorted(to_del, key=lambda x: x.number, reverse=True):
                    r_rc, r_out, r_err = self._run_helper(
                        ["fw-delete", str(r.number), r.raw_spec]
                    )
                    if r_rc != 0:
                        return False, (r_err or r_out or f"Failed to revert rule #{r.number}").strip()
                    self._log(f"[REVERTED] ufw --force delete {r.number}")
                return True, f"Reverted added rule ({cmd_preview})."

            self._push_undo(f"Revert add {cmd_preview}", _revert)

        return True, (out or f"Added rule ({cmd_preview}).").strip()

    def update_rule(self, rule_id: str, updated: FirewallRule) -> tuple[bool, str]:
        norm = updated.normalized()
        errs, _warns = validate_rule(norm)
        if errs:
            return False, "; ".join(errs)

        prev = self._ensure_cached_status()
        if not prev.helper_ready:
            return False, prev.helper_message
        if not prev.enabled:
            return False, "Enable the firewall before editing numbered rules (UFW requires active status for numbered edits)."

        old_rule = next((r for r in prev.rules if r.rule_id == rule_id), None)
        if old_rule is None:
            return False, "Rule not found; please refresh."
        if old_rule.direction == "fwd" or old_rule.is_app_profile:
            return (
                False,
                "Editing routed (FWD) or application-profile rules is not supported inline; delete and add a new rule instead.",
            )

        before_raws = [_norm_ws(r.raw_spec) for r in prev.rules]
        self._snapshot_if_enabled(f"edit_rule_{old_rule.number}")
        payload_json = json.dumps(norm.to_helper_dict())
        rc, out, err = self._run_helper(
            ["fw-edit", str(old_rule.number), old_rule.raw_spec, payload_json]
        )
        cmd_preview = format_ufw_command(build_ufw_rule_args(norm))
        if rc != 0:
            msg = (err or out or "Failed to edit rule").strip()
            self._log(f"[ERROR] Edit #{old_rule.number}: {msg}")
            return False, msg

        self._log(f"[APPLIED] Safe edit #{old_rule.number} -> {cmd_preview}")

        after = self.get_status()
        added_raws: list[str] = []
        rem = list(before_raws)
        for r in after.rules:
            nr = _norm_ws(r.raw_spec)
            if nr in rem:
                rem.remove(nr)
            else:
                added_raws.append(r.raw_spec)

        old_copy = deepcopy(old_rule)

        def _revert() -> tuple[bool, str]:
            # Re-add the old rule first, then delete the edited replacement(s)
            r_rc, r_out, r_err = self._run_helper(
                ["fw-add", json.dumps(old_copy.to_helper_dict())]
            )
            if r_rc != 0:
                return False, (r_err or r_out or "Failed to restore previous rule").strip()
            cur = self.get_status()
            to_del = [
                r for r in cur.rules if _norm_ws(r.raw_spec) in {_norm_ws(x) for x in added_raws}
            ]
            for r in sorted(to_del, key=lambda x: x.number, reverse=True):
                d_rc, d_out, d_err = self._run_helper(
                    ["fw-delete", str(r.number), r.raw_spec]
                )
                if d_rc != 0:
                    return False, (d_err or d_out or "Restored old rule, failed removing edited rule").strip()
            self._log(f"[REVERTED] Restored previous rule #{old_copy.number}")
            return True, f"Reverted edit on rule #{old_copy.number}."

        self._push_undo(f"Revert edit #{old_rule.number}", _revert)
        return True, (out or f"Updated rule #{old_rule.number} safely.").strip()

    def delete_rule(self, rule_id: str) -> tuple[bool, str]:
        prev = self._ensure_cached_status()
        if not prev.helper_ready:
            return False, prev.helper_message
        if not prev.enabled:
            return False, "Enable the firewall before deleting numbered rules."

        target = next((r for r in prev.rules if r.rule_id == rule_id), None)
        if target is None:
            return False, "Rule not found; please refresh."

        self._snapshot_if_enabled(f"delete_rule_{target.number}")
        rc, out, err = self._run_helper(
            ["fw-delete", str(target.number), target.raw_spec]
        )
        if rc != 0:
            msg = (err or out or f"Failed to delete rule #{target.number}").strip()
            self._log(f"[ERROR] ufw --force delete {target.number}: {msg}")
            return False, msg

        self._log(f"[APPLIED] ufw --force delete {target.number}  # {target.raw_spec}")

        if not target.is_app_profile and target.direction in ("in", "out"):
            saved = deepcopy(target)

            def _revert() -> tuple[bool, str]:
                r_rc, r_out, r_err = self._run_helper(
                    ["fw-add", json.dumps(saved.to_helper_dict())]
                )
                if r_rc != 0:
                    return False, (r_err or r_out or "Failed to re-add deleted rule").strip()
                self._log(
                    f"[REVERTED] {format_ufw_command(build_ufw_rule_args(saved))}"
                )
                return True, f"Restored deleted rule #{saved.number}."

            self._push_undo(f"Restore deleted rule #{target.number}", _revert)

        return True, (out or f"Deleted rule #{target.number}.").strip()

    def restore_safe_defaults(self, keep_rules: bool = True) -> tuple[bool, str]:
        prev = self._ensure_cached_status()
        if not prev.helper_ready:
            return False, prev.helper_message

        mode = "keep" if keep_rules else "reset"
        self._snapshot_if_enabled(f"restore_safe_{mode}")
        rc, out, err = self._run_helper(["fw-reset-safe", mode])
        if rc != 0:
            msg = (err or out or "Failed to restore safe defaults").strip()
            self._log(f"[ERROR] fw-reset-safe {mode}: {msg}")
            return False, msg

        self._log(
            "[APPLIED] Restored safe defaults (Incoming=deny, Outgoing=allow, Logging=low, Enabled"
            + (", rules preserved)" if keep_rules else ", rules reset)")
        )
        return True, (out or "Restored safe firewall defaults.").strip()

    def undo_last_change(self) -> tuple[bool, str]:
        if not self._undo_stack:
            return False, "Nothing to undo."
        step = self._undo_stack.pop()
        return step.rollback()

