# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate privileged helper input on both the GUI and helper sides.

Gateway, port, fingerprint, and operation checks never invoke a shell.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from fortigate_vpn_gui.helper.protocol import (
    ALLOWED_AUTH_MODES,
    ALLOWED_BACKENDS,
    ALLOWED_CREDENTIAL_KEYS,
    ALLOWED_DNS_KEYS,
    ALLOWED_OPERATIONS,
    ALLOWED_REQUEST_KEYS,
    BACKEND_IPSEC,
    BACKEND_OPENFORTIVPN,
    CAPABILITY_SSL_RESOLVED_DNS,
    FORBIDDEN_REQUEST_KEYS,
    SSL_DNS_MODE_LEGACY,
    SSL_DNS_MODES,
    ConnectRequest,
    HelperProtocolError,
    SslDnsSettings,
)
from fortigate_vpn_gui.vpn.ipsec.secrets import IpsecCredentials

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])$"
)
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MAX_LOCAL_DNS_DOMAINS = 16
_DNS_MSG = "SSL DNS settings are invalid."
_DNS_DOMAIN_MSG = "Local DNS domain is not valid."
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHELL_META = frozenset(";&|<>$`(){}!\\\"'\n\r\t,*?~#")
_PORT_MSG = "Port must be an integer between 1 and 65535."
_GW_HOST_MSG = "Gateway must be a hostname or IP address."
_AUTH_MODE_MSG = "Authentication mode must be saml or standard."
_BACKEND_MSG = "VPN backend must be openfortivpn or ipsec."


def _parse_ipsec_settings(payload: object):
    from fortigate_vpn_gui.profiles.ipsec import parse_ipsec_settings

    return parse_ipsec_settings(payload)


def normalize_sha256_fingerprint(value: object) -> str | None:
    """Return a lowercase 64-hex SHA-256 digest, or None if invalid."""
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    compact = re.sub(r"[\s:]", "", value.strip())
    if not _SHA256_HEX_RE.fullmatch(compact.lower()):
        return None
    return compact.lower()


def format_sha256_fingerprint(normalized: str) -> str:
    """Return colon-separated uppercase SHA-256 for display."""
    digest = normalize_sha256_fingerprint(normalized)
    if digest is None:
        return normalized
    return ":".join(digest[index : index + 2] for index in range(0, 64, 2)).upper()


def validate_port(value: object) -> int:
    """Return a TCP port in 1..65535."""
    if isinstance(value, bool) or not isinstance(value, int):
        if isinstance(value, str) and value.strip().isdigit():
            number = int(value.strip())
        else:
            raise HelperProtocolError("INVALID_PORT", _PORT_MSG)
    else:
        number = value
    if not 1 <= number <= 65535:
        raise HelperProtocolError("INVALID_PORT", _PORT_MSG)
    return number


def validate_gateway(value: object) -> str:
    """Return a hostname or IP with no whitespace, control, or shell syntax."""
    if not isinstance(value, str) or not value:
        raise HelperProtocolError("INVALID_GATEWAY", _GW_HOST_MSG)
    if value.strip() != value:
        raise HelperProtocolError(
            "INVALID_GATEWAY",
            "Gateway must not contain leading or trailing whitespace.",
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise HelperProtocolError("INVALID_GATEWAY", "Gateway must not contain control characters.")
    if any(char in _SHELL_META or char.isspace() for char in value):
        raise HelperProtocolError(
            "INVALID_GATEWAY",
            "Gateway must not contain shell or whitespace characters.",
        )
    if "/" in value or "\\" in value:
        raise HelperProtocolError("INVALID_GATEWAY", "Gateway must not contain path separators.")
    candidate = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    if _HOSTNAME_RE.fullmatch(candidate):
        return value
    try:
        ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise HelperProtocolError("INVALID_GATEWAY", _GW_HOST_MSG) from exc
    return value


def validate_fingerprint(value: object, *, required: bool = False) -> str | None:
    """Return a normalized SHA-256 fingerprint or None when omitted."""
    if value is None or value == "":
        if required:
            raise HelperProtocolError(
                "INVALID_FINGERPRINT",
                "Certificate fingerprint must be a SHA-256 hex digest.",
            )
        return None
    normalized = normalize_sha256_fingerprint(value)
    if normalized is None:
        raise HelperProtocolError(
            "INVALID_FINGERPRINT",
            "Certificate fingerprint must be a SHA-256 hex digest.",
        )
    return normalized


def parse_request_payload(payload: object) -> tuple[str, ConnectRequest | None]:
    """Parse a JSON-object request. Rejects commands, argv, and extra keys."""
    if not isinstance(payload, dict):
        raise HelperProtocolError("INVALID_REQUEST", "Request must be a JSON object.")
    keys = {str(key) for key in payload}
    forbidden = keys & FORBIDDEN_REQUEST_KEYS
    if forbidden:
        raise HelperProtocolError(
            "UNSUPPORTED_FIELD",
            "Request contains forbidden command or executable fields.",
        )
    operation = payload.get("operation")
    if not isinstance(operation, str) or operation not in ALLOWED_OPERATIONS:
        raise HelperProtocolError("UNSUPPORTED_OPERATION", "Unsupported helper operation.")
    allowed = ALLOWED_CREDENTIAL_KEYS if operation == "credentials" else ALLOWED_REQUEST_KEYS
    if operation != "connect":
        allowed = allowed | {"id", "operation"}
    extra = keys - allowed
    if extra:
        raise HelperProtocolError("UNSUPPORTED_FIELD", "Request contains unsupported fields.")
    request_id = payload.get("id")
    ident = request_id if isinstance(request_id, str) else None
    if operation != "connect":
        return operation, None
    auth_mode = payload.get("auth_mode", "standard")
    if not isinstance(auth_mode, str) or auth_mode not in ALLOWED_AUTH_MODES:
        raise HelperProtocolError("INVALID_AUTH_MODE", _AUTH_MODE_MSG)
    backend = payload.get("backend", BACKEND_OPENFORTIVPN)
    if not isinstance(backend, str) or backend not in ALLOWED_BACKENDS:
        raise HelperProtocolError("INVALID_BACKEND", _BACKEND_MSG)
    ipsec_payload = payload.get("ipsec")
    ipsec_data: dict[str, object] | None = None
    if backend == BACKEND_IPSEC:
        try:
            settings = _parse_ipsec_settings(ipsec_payload)
        except ValueError as exc:
            raise HelperProtocolError("INVALID_IPSEC", str(exc)) from exc
        if not settings.is_supported():
            raise HelperProtocolError("UNSUPPORTED_IPSEC", settings.support_summary())
        ipsec_data = settings.to_json()
    elif ipsec_payload not in (None, {}):
        raise HelperProtocolError("INVALID_IPSEC", "IPsec settings are only valid for IPsec.")
    dns_settings = parse_ssl_dns_payload(payload.get("dns"), backend=backend)
    request = ConnectRequest(
        gateway=validate_gateway(payload.get("gateway")),
        port=validate_port(payload.get("port")),
        auth_mode=auth_mode,
        trusted_certificate_fingerprint=validate_fingerprint(
            payload.get("trusted_certificate_fingerprint")
        ),
        request_id=ident,
        backend=backend,
        ipsec=ipsec_data,
        dns=dns_settings,
    )
    return operation, request


def parse_request_line(line: str) -> tuple[str, ConnectRequest | None, str | None]:
    """Parse one JSON-lines request. Returns operation, connect payload, id."""
    try:
        payload: Any = json.loads(line)
    except json.JSONDecodeError as exc:
        raise HelperProtocolError("INVALID_REQUEST", "Request is not valid JSON.") from exc
    if isinstance(payload, dict):
        request_id = payload.get("id") if isinstance(payload.get("id"), str) else None
    else:
        request_id = None
    operation, request = parse_request_payload(payload)
    return operation, request, request_id


def parse_credentials_payload(payload: object) -> IpsecCredentials:
    """Parse a credentials follow-up. Never used for SSL VPN."""
    if not isinstance(payload, dict):
        raise HelperProtocolError("INVALID_REQUEST", "Request must be a JSON object.")
    psk = payload.get("psk")
    username = payload.get("username")
    password = payload.get("password")
    if not isinstance(psk, str) or not psk:
        raise HelperProtocolError("INVALID_CREDENTIALS", "Pre-shared key is required.")
    if not isinstance(username, str) or not username.strip():
        raise HelperProtocolError("INVALID_CREDENTIALS", "IPsec username is required.")
    if not isinstance(password, str) or not password:
        raise HelperProtocolError("INVALID_CREDENTIALS", "IPsec password is required.")
    return IpsecCredentials(psk=psk, username=username.strip(), password=password)


def connect_request_from_fields(
    *,
    gateway: object,
    port: object,
    auth_mode: object,
    trusted_certificate_fingerprint: object = None,
    request_id: str | None = None,
    backend: object = BACKEND_OPENFORTIVPN,
    ipsec: object = None,
    dns: object = None,
) -> ConnectRequest:
    """Validate GUI-side connect fields before they are sent to the helper."""
    if not isinstance(auth_mode, str) or auth_mode not in ALLOWED_AUTH_MODES:
        raise HelperProtocolError("INVALID_AUTH_MODE", _AUTH_MODE_MSG)
    if not isinstance(backend, str) or backend not in ALLOWED_BACKENDS:
        raise HelperProtocolError("INVALID_BACKEND", _BACKEND_MSG)
    ipsec_data: dict[str, object] | None = None
    if backend == BACKEND_IPSEC:
        try:
            settings = _parse_ipsec_settings(ipsec)
        except ValueError as exc:
            raise HelperProtocolError("INVALID_IPSEC", str(exc)) from exc
        if not settings.is_supported():
            raise HelperProtocolError("UNSUPPORTED_IPSEC", settings.support_summary())
        ipsec_data = settings.to_json()
    dns_settings = parse_ssl_dns_payload(dns, backend=backend)
    return ConnectRequest(
        gateway=validate_gateway(gateway),
        port=validate_port(port),
        auth_mode=auth_mode,
        trusted_certificate_fingerprint=validate_fingerprint(trusted_certificate_fingerprint),
        request_id=request_id,
        backend=backend,
        ipsec=ipsec_data,
        dns=dns_settings,
    )


def parse_ssl_dns_payload(payload: object, *, backend: str) -> SslDnsSettings | None:
    """Validate optional SSL ``dns`` object. Missing payload means legacy DNS."""
    if payload in (None, {}):
        return None
    if backend != BACKEND_OPENFORTIVPN:
        raise HelperProtocolError("INVALID_DNS", "SSL DNS settings are only valid for SSL VPN.")
    if not isinstance(payload, dict):
        raise HelperProtocolError("INVALID_DNS", _DNS_MSG)
    extra = {str(key) for key in payload} - ALLOWED_DNS_KEYS
    if extra:
        raise HelperProtocolError("UNSUPPORTED_FIELD", "Request contains unsupported fields.")
    mode = payload.get("mode", SSL_DNS_MODE_LEGACY)
    if not isinstance(mode, str) or mode not in SSL_DNS_MODES:
        raise HelperProtocolError("INVALID_DNS", _DNS_MSG)
    domains = parse_local_dns_domains(payload.get("local_domains", ()))
    if mode == SSL_DNS_MODE_LEGACY and not domains:
        return None
    return SslDnsSettings(mode=mode, local_domains=domains)


def parse_local_dns_domains(value: object) -> tuple[str, ...]:
    """Return validated local DNS domains. Empty input is allowed."""
    if value in (None, "", ()):
        return ()
    if isinstance(value, str):
        raw_items = _split_domain_text(value)
    elif isinstance(value, (list, tuple)):
        raw_items = [str(item) for item in value]
    else:
        raise HelperProtocolError("INVALID_DNS", _DNS_DOMAIN_MSG)
    if len(raw_items) > _MAX_LOCAL_DNS_DOMAINS:
        raise HelperProtocolError(
            "INVALID_DNS",
            f"At most {_MAX_LOCAL_DNS_DOMAINS} local DNS domains are allowed.",
        )
    seen: list[str] = []
    for item in raw_items:
        domain = normalize_dns_domain(item)
        if domain is None:
            raise HelperProtocolError("INVALID_DNS", _DNS_DOMAIN_MSG)
        if domain not in seen:
            seen.append(domain)
    return tuple(seen)


def normalize_dns_domain(value: object) -> str | None:
    """Return a lowercase routing domain, or None if *value* is unsafe."""
    if not isinstance(value, str):
        return None
    text = value.strip().strip(".").lower()
    if not text or text in {".", "~", "~."} or len(text) > 253:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        return None
    if any(char in _SHELL_META or char.isspace() for char in text):
        return None
    labels = text.split(".")
    if not labels or any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        return None
    return text


def _split_domain_text(value: str) -> list[str]:
    return [part for part in value.replace(",", " ").replace(";", " ").split() if part]


def required_helper_capabilities_for_request(request: ConnectRequest) -> frozenset[str]:
    """Return helper capabilities required to execute *request*."""
    if request.backend == BACKEND_OPENFORTIVPN:
        if request.dns is not None and request.dns.is_split():
            return frozenset({CAPABILITY_SSL_RESOLVED_DNS})
        return frozenset()
    if request.backend != BACKEND_IPSEC or request.ipsec is None:
        return frozenset()
    return _parse_ipsec_settings(request.ipsec).required_helper_capabilities()
