# SPDX-License-Identifier: GPL-3.0-or-later
"""Connection profile data model and validation.

Profiles never include passwords, SAML tokens, cookies, client secrets, or
MFA material. Those keys are rejected if they appear in stored JSON.
``trusted_cert_sha256`` is an optional certificate pin, not a secret.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass

from fortigate_vpn_gui.helper.protocol import (
    SSL_DNS_MODE_LEGACY,
    SSL_DNS_MODE_SPLIT,
    SSL_DNS_MODES,
    HelperProtocolError,
    SslDnsSettings,
)
from fortigate_vpn_gui.helper.validation import (
    normalize_sha256_fingerprint,
    parse_local_dns_domains,
    validate_gateway,
)
from fortigate_vpn_gui.profiles.ipsec import (
    VPN_TYPE_IPSEC,
    VPN_TYPE_SSL,
    VPN_TYPES,
    IpsecSettings,
    default_ipsec_settings,
    parse_ipsec_settings,
)

SCHEMA_VERSION = 1

AUTH_SAML_LABEL = "SAML / SSO"
AUTH_PASSWORD_LABEL = "Username / Password"
VPN_TYPE_SSL_LABEL = "SSL VPN"
VPN_TYPE_IPSEC_LABEL = "IPsec"
VPN_TYPE_IKEV1_LABEL = "IPsec IKEv1"
VPN_TYPE_IKEV2_SAML_LABEL = "IPsec IKEv2 SAML/SSO"

PROFILE_FAMILY_SSL = "ssl"
PROFILE_FAMILY_IKEV1 = "ikev1"
PROFILE_FAMILY_IKEV2_SAML = "ikev2_saml"
PROFILE_FAMILIES = frozenset({PROFILE_FAMILY_SSL, PROFILE_FAMILY_IKEV1, PROFILE_FAMILY_IKEV2_SAML})
PROFILE_FAMILY_LABELS = {
    PROFILE_FAMILY_SSL: VPN_TYPE_SSL_LABEL,
    PROFILE_FAMILY_IKEV1: VPN_TYPE_IKEV1_LABEL,
    PROFILE_FAMILY_IKEV2_SAML: VPN_TYPE_IKEV2_SAML_LABEL,
}

# Keys that must never be persisted or round-tripped from disk.
FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "client_secret",
        "token",
        "saml_token",
        "access_token",
        "refresh_token",
        "cookie",
        "cookies",
        "mfa",
        "otp",
        "totp",
        "pin",
        "psk",
        "preshared_key",
        "pre_shared_key",
        "xauth_password",
        "ike_secret",
        "tokenid",
        "fct_token_id",
        "fct_uid",
        "eap_identity",
        "eap_password",
        "authorization",
        "private_key",
        "privatekey",
        "saml_session",
        "auth_cache",
    }
)

STORED_FIELDS = (
    "id",
    "name",
    "gateway",
    "port",
    "description",
    "username_hint",
    "use_sso",
    "trusted_cert_sha256",
    "vpn_type",
    "ssl_dns_mode",
    "ssl_local_dns_domains",
)

_MAX_NAME_LENGTH = 200
_MAX_GATEWAY_LENGTH = 253
_MAX_TEXT_LENGTH = 1000


class ProfileError(Exception):
    """Base error for profile operations."""


class ProfileValidationError(ProfileError):
    """One or more field validation failures."""

    def __init__(
        self,
        errors: list[str],
        field_errors: dict[str, str] | None = None,
    ) -> None:
        self.errors = errors
        self.field_errors = dict(field_errors or {})
        super().__init__("; ".join(errors))


class ProfileNotFoundError(ProfileError):
    """The requested profile id does not exist."""


@dataclass(frozen=True)
class ConnectionProfile:
    """A saved FortiGate connection profile (non-secret fields only)."""

    id: str
    name: str
    gateway: str
    port: int = 443
    description: str = ""
    username_hint: str = ""
    use_sso: bool = True
    trusted_cert_sha256: str | None = None
    vpn_type: str = VPN_TYPE_SSL
    ipsec: IpsecSettings | None = None
    ssl_dns_mode: str = SSL_DNS_MODE_LEGACY
    ssl_local_dns_domains: tuple[str, ...] = ()

    def to_json(self) -> dict[str, object]:
        """Return the JSON-serialisable record. Secret keys are never included."""
        payload = {key: asdict(self)[key] for key in STORED_FIELDS}
        payload["ssl_local_dns_domains"] = list(self.ssl_local_dns_domains)
        if not payload.get("trusted_cert_sha256"):
            payload["trusted_cert_sha256"] = None
        if self.is_ipsec():
            settings = self.ipsec or default_ipsec_settings()
            payload["ipsec"] = settings.to_json()
            payload.pop("ssl_dns_mode", None)
            payload.pop("ssl_local_dns_domains", None)
        return payload

    def is_ssl(self) -> bool:
        return self.vpn_type == VPN_TYPE_SSL

    def is_ipsec(self) -> bool:
        return self.vpn_type == VPN_TYPE_IPSEC

    def is_ipsec_saml_preauth(self) -> bool:
        """Return True when this profile uses unprivileged IPsec SAML pre-auth.

        The user-facing workflow is SSO/SAML. Internally that is IKEv2 + EAP
        (EAP-MSCHAPv2) with SAML pre-authentication. ``use_sso`` is kept in
        sync on save; routing keys off the structured combo so a stored
        IKEv2+EAP profile is not sent through the PSK/XAuth dialog.
        """
        if not self.is_ipsec():
            return False
        settings = self.ipsec or default_ipsec_settings()
        return settings.allows_saml_preauth()

    def requires_ipsec_connect_credentials(self) -> bool:
        """Return True when Connect must prompt for PSK + XAuth credentials."""
        return self.is_ipsec() and not self.is_ipsec_saml_preauth()

    def profile_family(self) -> str:
        """Return the user-facing VPN family. Stored ``vpn_type`` stays ssl|ipsec."""
        if self.is_ipsec_saml_preauth():
            return PROFILE_FAMILY_IKEV2_SAML
        if self.is_ipsec():
            return PROFILE_FAMILY_IKEV1
        return PROFILE_FAMILY_SSL

    def vpn_type_label(self) -> str:
        return PROFILE_FAMILY_LABELS.get(self.profile_family(), VPN_TYPE_SSL_LABEL)

    def is_connectable(self) -> bool:
        """Return True when this release can start the stored combination."""
        if self.is_ssl():
            return True
        settings = self.ipsec or default_ipsec_settings()
        return settings.is_supported()

    def connect_block_reason(self) -> str | None:
        """Return a user-facing reason when Connect must stay disabled."""
        if self.is_connectable():
            return None
        settings = self.ipsec or default_ipsec_settings()
        return settings.support_summary()

    def auth_label(self) -> str:
        """Return the human-readable authentication mode."""
        if self.is_ipsec():
            settings = self.ipsec or default_ipsec_settings()
            return settings.auth_label()
        return auth_mode_label(self.use_sso)

    def ipsec_payload(self) -> dict[str, object] | None:
        """Return stored IPsec settings, or None for SSL profiles."""
        if not self.is_ipsec():
            return None
        settings = self.ipsec or default_ipsec_settings()
        return settings.to_json()

    def uses_ssl_split_dns(self) -> bool:
        """Return True when this SSL profile opted into systemd-resolved Split DNS."""
        return self.is_ssl() and self.ssl_dns_mode == SSL_DNS_MODE_SPLIT

    def ssl_dns_payload(self) -> dict[str, object] | None:
        """Return the helper ``dns`` object, or None for Legacy DNS / IPsec."""
        if not self.uses_ssl_split_dns():
            return None
        return SslDnsSettings(
            mode=SSL_DNS_MODE_SPLIT,
            local_domains=self.ssl_local_dns_domains,
        ).to_json()


def auth_mode_label(use_sso: bool) -> str:
    """Return the authentication label used in Profiles and Connection."""
    return AUTH_SAML_LABEL if use_sso else AUTH_PASSWORD_LABEL


def new_profile_id() -> str:
    """Return a stable unique identifier."""
    return uuid.uuid4().hex


def unique_copy_name(base: str, existing_names: Iterable[str]) -> str:
    """Return a deterministic unique name for a duplicated profile."""
    return unique_suffixed_name(base, existing_names, stem="copy")


def unique_imported_name(base: str, existing_names: Iterable[str]) -> str:
    """Return a unique name when an imported profile collides."""
    taken = {name.casefold() for name in existing_names}
    if base.strip().casefold() not in taken:
        trimmed = base.strip() or "Profile"
        if len(trimmed) <= _MAX_NAME_LENGTH:
            return trimmed
        return trimmed[:_MAX_NAME_LENGTH].rstrip()
    return unique_suffixed_name(base, existing_names, stem="imported")


def unique_suffixed_name(base: str, existing_names: Iterable[str], *, stem: str = "copy") -> str:
    """Return a deterministic unique name using `` (stem)`` then `` (stem N)``."""
    taken = {name.casefold() for name in existing_names}
    suffix = f" ({stem})"
    candidate = _with_copy_suffix(base, suffix)
    if candidate.casefold() not in taken:
        return candidate
    index = 2
    while True:
        suffix = f" ({stem} {index})"
        candidate = _with_copy_suffix(base, suffix)
        if candidate.casefold() not in taken:
            return candidate
        index += 1


def build_profile(
    *,
    profile_id: str | None = None,
    name: object,
    gateway: object,
    port: object = 443,
    description: object = "",
    username_hint: object = "",
    use_sso: object = True,
    trusted_cert_sha256: object = None,
    vpn_type: object = VPN_TYPE_SSL,
    ipsec: object = None,
    ssl_dns_mode: object = SSL_DNS_MODE_LEGACY,
    ssl_local_dns_domains: object = (),
) -> ConnectionProfile:
    """Validate and construct a profile. Raises ``ProfileValidationError``."""
    errors: list[str] = []
    field_errors: dict[str, str] = {}

    ident = str(profile_id).strip() if profile_id is not None else new_profile_id()
    if not ident:
        _add_error(errors, field_errors, "id", "Profile id cannot be empty.")

    name_text = _as_text(name)
    if name_text is None or not name_text.strip():
        _add_error(errors, field_errors, "name", "Profile name is required.")
        name_text = None
    elif len(name_text.strip()) > _MAX_NAME_LENGTH:
        _add_error(
            errors,
            field_errors,
            "name",
            f"Profile name must be at most {_MAX_NAME_LENGTH} characters.",
        )
        name_text = None
    else:
        name_text = name_text.strip()

    gateway_text = _normalize_gateway(gateway, errors, field_errors)

    port_value = _as_port(port)
    if port_value is None:
        _add_error(
            errors,
            field_errors,
            "port",
            "Port must be between 1 and 65535.",
        )

    description_text = _as_optional_text(description, "Description", _MAX_TEXT_LENGTH, errors)
    hint_text = _as_optional_text(username_hint, "Username hint", _MAX_TEXT_LENGTH, errors)

    sso_value = _as_bool(use_sso)
    if sso_value is None:
        _add_error(errors, field_errors, "use_sso", "Authentication mode must be true or false.")

    type_value = VPN_TYPE_SSL if vpn_type in (None, "") else vpn_type
    if not isinstance(type_value, str) or type_value not in VPN_TYPES:
        _add_error(errors, field_errors, "vpn_type", "VPN type must be SSL VPN or IPsec.")
        type_value = VPN_TYPE_SSL

    ipsec_settings: IpsecSettings | None = None
    if type_value == VPN_TYPE_IPSEC:
        try:
            ipsec_settings = parse_ipsec_settings(ipsec)
        except ValueError as exc:
            _add_error(errors, field_errors, "ipsec", str(exc))
            ipsec_settings = default_ipsec_settings()
        if sso_value and not ipsec_settings.allows_saml_preauth():
            sso_value = False
    else:
        ipsec_settings = None

    dns_mode = SSL_DNS_MODE_LEGACY
    dns_domains: tuple[str, ...] = ()
    if type_value == VPN_TYPE_SSL:
        dns_mode, dns_domains = _parse_ssl_dns_fields(
            ssl_dns_mode,
            ssl_local_dns_domains,
            errors,
            field_errors,
        )

    pin_value: str | None = None
    if trusted_cert_sha256 not in (None, ""):
        pin_value = normalize_sha256_fingerprint(trusted_cert_sha256)
        if pin_value is None:
            _add_error(
                errors,
                field_errors,
                "trusted_cert_sha256",
                "Trusted certificate fingerprint must be a SHA-256 hex digest.",
            )

    if errors:
        raise ProfileValidationError(errors, field_errors=field_errors)

    assert name_text is not None
    assert gateway_text is not None
    assert port_value is not None
    assert description_text is not None
    assert hint_text is not None
    assert sso_value is not None

    return ConnectionProfile(
        id=ident,
        name=name_text,
        gateway=gateway_text,
        port=port_value,
        description=description_text,
        username_hint=hint_text,
        use_sso=sso_value,
        trusted_cert_sha256=pin_value,
        vpn_type=type_value,
        ipsec=ipsec_settings if type_value == VPN_TYPE_IPSEC else None,
        ssl_dns_mode=dns_mode if type_value == VPN_TYPE_SSL else SSL_DNS_MODE_LEGACY,
        ssl_local_dns_domains=dns_domains if type_value == VPN_TYPE_SSL else (),
    )


def _with_copy_suffix(base: str, suffix: str) -> str:
    budget = _MAX_NAME_LENGTH - len(suffix)
    trimmed = base.strip()
    if budget < 1:
        return suffix.strip()[:_MAX_NAME_LENGTH]
    if len(trimmed) > budget:
        trimmed = trimmed[:budget].rstrip()
    if not trimmed:
        trimmed = "Profile"[:budget]
    return trimmed + suffix


def _add_error(
    errors: list[str],
    field_errors: dict[str, str],
    field: str,
    message: str,
) -> None:
    errors.append(message)
    field_errors.setdefault(field, message)


def _normalize_gateway(
    value: object,
    errors: list[str],
    field_errors: dict[str, str],
) -> str | None:
    gateway_text = _as_text(value)
    if gateway_text is None:
        _add_error(errors, field_errors, "gateway", "Gateway is required.")
        return None
    stripped = gateway_text.strip()
    if not stripped:
        _add_error(errors, field_errors, "gateway", "Gateway is required.")
        return None
    if len(stripped) > _MAX_GATEWAY_LENGTH:
        _add_error(
            errors,
            field_errors,
            "gateway",
            f"Gateway must be at most {_MAX_GATEWAY_LENGTH} characters.",
        )
        return None
    try:
        return validate_gateway(stripped)
    except HelperProtocolError:
        _add_error(errors, field_errors, "gateway", "Enter a valid gateway.")
        return None


def _as_text(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return None
    if not isinstance(value, str):
        return None
    return value


def _as_optional_text(
    value: object,
    label: str,
    max_length: int,
    errors: list[str],
) -> str | None:
    if value is None:
        return ""
    if isinstance(value, bool) or isinstance(value, (int, float)):
        errors.append(f"{label} must be text.")
        return None
    if not isinstance(value, str):
        errors.append(f"{label} must be text.")
        return None
    text = value.strip()
    if len(text) > max_length:
        errors.append(f"{label} must be at most {max_length} characters.")
        return None
    return text


def _as_port(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
    else:
        return None
    if 1 <= number <= 65535:
        return number
    return None


def _as_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _parse_ssl_dns_fields(
    mode: object,
    domains: object,
    errors: list[str],
    field_errors: dict[str, str],
) -> tuple[str, tuple[str, ...]]:
    selected = SSL_DNS_MODE_LEGACY if mode in (None, "") else mode
    if not isinstance(selected, str) or selected not in SSL_DNS_MODES:
        _add_error(
            errors,
            field_errors,
            "ssl_dns_mode",
            "SSL DNS mode must be legacy or split.",
        )
        selected = SSL_DNS_MODE_LEGACY
    try:
        parsed = parse_local_dns_domains(domains)
    except HelperProtocolError:
        _add_error(
            errors,
            field_errors,
            "ssl_local_dns_domains",
            "Enter valid local DNS domains, separated by commas or spaces.",
        )
        parsed = ()
    return selected, parsed
