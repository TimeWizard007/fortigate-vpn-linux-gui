# SPDX-License-Identifier: GPL-3.0-or-later
"""SSL VPN Split DNS overlay via the existing IPsec systemd-resolved helpers.

OpenFortiVPN is started with ``--set-dns=0 --pppd-use-peerdns=0``. This module
parses the FortiGate-assigned VIP/DNS from logs, installs a temporary
per-link overlay on the detected PPP interface, and restores it. It never
edits ``/etc/resolv.conf``. IPsec DNS behaviour is unchanged.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from fortigate_vpn_gui.helper.ipsec_dns import (
    DnsRestoreResult,
    DnsState,
    RunArgv,
    apply_temporary_vpn_dns,
    inspect_link_dns,
    link_is_nm_managed,
    lookup_interface_for_address,
    restore_from_state_path,
    write_dns_state,
)
from fortigate_vpn_gui.helper.protocol import SslDnsSettings

LIVE_SSL_DNS_STATE = Path("/run/openfortivpn.fvl.dns")
LIVE_SSL_LAN_DNS_STATE = Path("/run/openfortivpn.fvl.lan-dns")

_ADDRESSES_RE = re.compile(
    r"Got addresses:\s*\[([^\]]*)\],\s*ns\s*\[([^\]]*)\]"
    r"(?:\s*,\s*ns_suffix\s*\[([^\]]*)\])?",
    re.IGNORECASE,
)
_IFACE_UP_RE = re.compile(r"Interface\s+(\S+)\s+is\s+UP\b", re.IGNORECASE)
_DEV_RE = re.compile(r"\bdev\s+(\S+)")
_IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,14}$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


@dataclass(frozen=True)
class OpenfortivpnAddressInfo:
    """VIP and DNS servers logged by openfortivpn before it would apply DNS."""

    vip: str | None = None
    dns_servers: tuple[str, ...] = ()
    dns_suffixes: tuple[str, ...] = ()


@dataclass(frozen=True)
class SslDnsApplyResult:
    """Outcome of installing the SSL Split DNS overlay."""

    applied: bool
    interface: str | None = None
    servers: tuple[str, ...] = ()
    skipped_servers: tuple[str, ...] = ()
    lan_interface: str | None = None
    detail: str = ""


def parse_openfortivpn_addresses_line(line: str) -> OpenfortivpnAddressInfo | None:
    """Return VIP/DNS parsed from an openfortivpn ``Got addresses`` line."""
    match = _ADDRESSES_RE.search(line)
    if match is None:
        return None
    vip = _usable_ipv4(match.group(1).strip())
    servers = tuple(
        item
        for item in (_usable_ipv4(part.strip()) for part in match.group(2).split(","))
        if item is not None
    )
    suffixes = _tokens(match.group(3))
    if vip is None and not servers and not suffixes:
        return None
    return OpenfortivpnAddressInfo(vip=vip, dns_servers=servers, dns_suffixes=suffixes)


def parse_openfortivpn_interface_line(line: str) -> str | None:
    """Return the PPP/TUN interface name from ``Interface pppN is UP``."""
    match = _IFACE_UP_RE.search(line)
    if match is None:
        return None
    return _safe_interface(match.group(1))


def parse_route_device(text: str) -> str | None:
    """Return the ``dev`` interface from ``ip route get`` / default-route output."""
    match = _DEV_RE.search(text or "")
    if match is None:
        return None
    return _safe_interface(match.group(1))


def dns_servers_routed_via_interface(
    servers: Sequence[str],
    interface: str,
    *,
    run: RunArgv | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split *servers* into those routed via *interface* and those that are not."""
    kept: list[str] = []
    skipped: list[str] = []
    for server in servers:
        device = lookup_route_device(server, run=run)
        if device == interface:
            kept.append(server)
        else:
            skipped.append(server)
    return tuple(kept), tuple(skipped)


def lookup_route_device(address: str, *, run: RunArgv | None = None) -> str | None:
    """Return the egress interface for *address*, or None when unknown."""
    runner = run or _run
    try:
        completed = runner(
            ["ip", "-o", "route", "get", address],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    return parse_route_device(completed.stdout or "")


def lookup_default_route_interface(
    *,
    exclude: str | None = None,
    run: RunArgv | None = None,
) -> str | None:
    """Return the current default-route interface, skipping *exclude* when set."""
    runner = run or _run
    try:
        completed = runner(
            ["ip", "-o", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    for raw in (completed.stdout or "").splitlines():
        device = parse_route_device(raw)
        if device and device != exclude:
            return device
    return None


def resolve_ssl_vpn_interface(
    *,
    logged_interface: str | None,
    vip: str | None,
    run: RunArgv | None = None,
) -> str | None:
    """Prefer the logged PPP iface, then the iface that currently owns *vip*."""
    if logged_interface:
        return logged_interface
    if vip:
        found = lookup_interface_for_address(vip, run=run)
        return _safe_interface(found) if found else None
    return None


def apply_ssl_split_dns(
    *,
    interface: str,
    servers: Sequence[str],
    settings: SslDnsSettings,
    vpn_state_path: Path,
    lan_state_path: Path,
    run: RunArgv | None = None,
) -> SslDnsApplyResult:
    """Install catch-all VPN DNS on *interface* and optional LAN routing domains."""
    runner = run or _run
    if not interface or not servers:
        return SslDnsApplyResult(
            applied=False,
            detail="VPN DNS apply requires an interface and servers",
        )
    kept, skipped = dns_servers_routed_via_interface(servers, interface, run=runner)
    if not kept:
        joined = ", ".join(servers)
        return SslDnsApplyResult(
            applied=False,
            interface=interface,
            skipped_servers=skipped or tuple(servers),
            detail=(
                "no FortiGate DNS servers are routed via the VPN interface; "
                f"refusing overlay for {joined or '(none)'}"
            ),
        )
    try:
        apply_temporary_vpn_dns(
            interface,
            kept,
            vpn_state_path,
            catch_all=True,
            run=runner,
        )
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        restore_from_state_path(vpn_state_path, run=runner)
        return SslDnsApplyResult(
            applied=False,
            interface=interface,
            servers=kept,
            skipped_servers=skipped,
            detail=str(exc) or "resolvectl overlay failed",
        )
    lan_iface = None
    extra = tuple(item for item in settings.local_domains if item)
    if extra:
        lan_iface = lookup_default_route_interface(exclude=interface, run=runner)
        if lan_iface is None:
            restore_from_state_path(vpn_state_path, run=runner)
            return SslDnsApplyResult(
                applied=False,
                interface=interface,
                servers=kept,
                skipped_servers=skipped,
                detail="local DNS domains were set but the LAN interface could not be detected",
            )
        try:
            _overlay_lan_domains(lan_iface, extra, lan_state_path, run=runner)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            restore_from_state_path(lan_state_path, run=runner)
            restore_from_state_path(vpn_state_path, run=runner)
            return SslDnsApplyResult(
                applied=False,
                interface=interface,
                servers=kept,
                skipped_servers=skipped,
                lan_interface=lan_iface,
                detail=str(exc) or "LAN DNS domain overlay failed",
            )
    return SslDnsApplyResult(
        applied=True,
        interface=interface,
        servers=kept,
        skipped_servers=skipped,
        lan_interface=lan_iface,
        detail="ssl split dns overlay applied",
    )


def restore_ssl_split_dns(
    *,
    vpn_state_path: Path,
    lan_state_path: Path,
    run: RunArgv | None = None,
) -> DnsRestoreResult | None:
    """Restore LAN then VPN overlays recorded in the SSL state files."""
    runner = run or _run
    lan_result = restore_from_state_path(lan_state_path, run=runner)
    vpn_result = restore_from_state_path(vpn_state_path, run=runner)
    if lan_result is None and vpn_result is None:
        return None
    if vpn_result is not None:
        return vpn_result
    return lan_result


def recover_ssl_dns_leftovers(
    *,
    vpn_state_path: Path = LIVE_SSL_DNS_STATE,
    lan_state_path: Path = LIVE_SSL_LAN_DNS_STATE,
    run: RunArgv | None = None,
) -> DnsRestoreResult | None:
    """Best-effort restore of a previous SSL DNS overlay left in ``/run``."""
    return restore_ssl_split_dns(
        vpn_state_path=vpn_state_path,
        lan_state_path=lan_state_path,
        run=run,
    )


def _overlay_lan_domains(
    interface: str,
    extra_domains: Sequence[str],
    state_path: Path,
    *,
    run: RunArgv,
) -> None:
    """Add routing domains on the LAN link without replacing its DNS servers."""
    snapshot = inspect_link_dns(interface, run=run)
    state = DnsState(
        interface=interface,
        servers=snapshot.servers,
        pre_vpn=snapshot,
        nm_managed=link_is_nm_managed(interface, run=run),
    )
    write_dns_state(state_path, state)
    merged: list[str] = list(snapshot.domains)
    for domain in extra_domains:
        if domain and domain not in merged:
            merged.append(domain)
    if tuple(merged) == snapshot.domains:
        return
    completed = run(
        ["resolvectl", "domain", interface, *merged],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(detail or "resolvectl domain failed")


def _usable_ipv4(value: str) -> str | None:
    if not value or not _IPV4_RE.fullmatch(value):
        return None
    try:
        parsed = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    if parsed.is_unspecified or parsed.is_multicast or parsed.is_loopback:
        return None
    return str(parsed)


def _tokens(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    items: list[str] = []
    for part in raw.replace(",", " ").replace(";", " ").split():
        text = part.strip().strip(".")
        if text and text not in items:
            items.append(text)
    return tuple(items)


def _safe_interface(value: str | None) -> str | None:
    if not value:
        return None
    if "/" in value or "\\" in value or any(ord(char) < 32 for char in value):
        return None
    if _IFACE_RE.fullmatch(value) is None:
        return None
    return value


def _run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, **kwargs)  # noqa: S603 — list argv, shell=False
