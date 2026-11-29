# SPDX-License-Identifier: GPL-3.0-or-later
"""SSL Split DNS overlay tests. No live VPN, resolvectl, or /etc/resolv.conf edits."""

from __future__ import annotations

from pathlib import Path

import pytest

from fortigate_vpn_gui.command import CommandConstructionError, build_openfortivpn_argv
from fortigate_vpn_gui.helper.argv import build_helper_argv
from fortigate_vpn_gui.helper.protocol import (
    CAPABILITY_SSL_RESOLVED_DNS,
    HELPER_CAPABILITIES,
    PROTOCOL_VERSION,
    HelperEventKind,
    HelperProtocolError,
    helper_has_capabilities,
)
from fortigate_vpn_gui.helper.service import HelperService
from fortigate_vpn_gui.helper.ssl_dns import (
    apply_ssl_split_dns,
    parse_openfortivpn_addresses_line,
    parse_openfortivpn_interface_line,
    parse_route_device,
)
from fortigate_vpn_gui.helper.validation import (
    connect_request_from_fields,
    parse_request_payload,
    required_helper_capabilities_for_request,
)
from fortigate_vpn_gui.profiles.model import build_profile
from tests.test_ipsec_dns import FakeResolved, _assert_no_resolvectl_revert, _completed
from tests.vpn_fakes import FakeVpnProcess, VpnHarness

_VPN_DNS = "192.0.2.53"
_LAN_DNS = "192.0.2.1"
_LAN_SRC = "192.0.2.50"
_LAN_DOMAIN = "lan.example"
_VPN_VIP = "10.10.80.2"
_PUBLIC_DNS = "8.8.8.8"


class FakeSslResolved(FakeResolved):
    """LAN + PPP stand-in with per-destination route answers."""

    def __init__(
        self,
        *,
        lan_iface: str = "enp3s0",
        vpn_iface: str = "ppp0",
        routed: tuple[str, ...] = (_VPN_DNS,),
        servers: tuple[str, ...] = (_LAN_DNS,),
        domains: tuple[str, ...] = (_LAN_DOMAIN,),
        fail_lan_domain: bool = False,
    ) -> None:
        super().__init__(interface=lan_iface, servers=servers, domains=domains, nm_managed=True)
        self.vpn_iface = vpn_iface
        self.routed = set(routed)
        self.fail_lan_domain = fail_lan_domain
        self.links[vpn_iface] = {"servers": [], "domains": [], "default_route": True}

    def run(self, argv, **kwargs):
        cmd = list(argv)
        if self.fail_lan_domain and cmd[:3] == ["resolvectl", "domain", self.interface]:
            return _completed(returncode=1, stderr="lan domain overlay failed")
        if cmd[:4] == ["ip", "-o", "route", "get"] and len(cmd) >= 5:
            address = cmd[4]
            if address in self.routed:
                return _completed(f"{address} dev {self.vpn_iface} src {_VPN_VIP}")
            return _completed(f"{address} via {_LAN_DNS} dev {self.interface} src {_LAN_SRC}")
        if cmd[:4] == ["ip", "-o", "route", "show"]:
            return _completed(f"default via {_LAN_DNS} dev {self.interface} proto dhcp")
        if cmd[:3] == ["ip", "-o", "addr"]:
            return _completed(f"19: {self.vpn_iface}    inet {_VPN_VIP}/32")
        return super().run(argv, **kwargs)


def test_parse_openfortivpn_got_addresses_and_interface() -> None:
    info = parse_openfortivpn_addresses_line(
        f"INFO: Got addresses: [{_VPN_VIP}], ns [{_VPN_DNS}, {_PUBLIC_DNS}]"
    )
    assert info is not None
    assert info.vip == _VPN_VIP
    assert info.dns_servers == (_VPN_DNS, _PUBLIC_DNS)
    suffix = parse_openfortivpn_addresses_line(
        f"INFO: Got addresses: [{_VPN_VIP}], ns [{_VPN_DNS}, {_PUBLIC_DNS}], "
        "ns_suffix [corp.example]"
    )
    assert suffix is not None
    assert suffix.dns_suffixes == ("corp.example",)
    zeros = parse_openfortivpn_addresses_line(
        f"INFO: Got addresses: [{_VPN_VIP}], ns [0.0.0.0, 0.0.0.0]"
    )
    assert zeros is not None
    assert zeros.dns_servers == ()
    assert parse_openfortivpn_interface_line("INFO: Interface ppp0 is UP.") == "ppp0"
    assert parse_route_device(f"{_PUBLIC_DNS} via {_LAN_DNS} dev enp3s0 src {_LAN_SRC}") == "enp3s0"


def test_legacy_ssl_profile_does_not_require_dns_capability() -> None:
    profile = build_profile(name="Office", gateway="vpn.example.com")
    assert profile.ssl_dns_mode == "legacy"
    assert profile.uses_ssl_split_dns() is False
    assert profile.ssl_dns_payload() is None
    request = connect_request_from_fields(
        gateway=profile.gateway,
        port=profile.port,
        auth_mode="saml",
    )
    assert request.dns is None
    assert required_helper_capabilities_for_request(request) == frozenset()


def test_split_ssl_profile_roundtrip(tmp_path: Path) -> None:
    from fortigate_vpn_gui.profiles.manager import ProfileManager

    manager = ProfileManager(config_dir=tmp_path / "cfg")
    created = manager.add(
        name="Office",
        gateway="vpn.example.com",
        ssl_dns_mode="split",
        ssl_local_dns_domains="lan.example, corp.example",
    )
    assert created.uses_ssl_split_dns() is True
    assert created.ssl_local_dns_domains == ("lan.example", "corp.example")
    reloaded = ProfileManager(config_dir=tmp_path / "cfg").get(created.id)
    assert reloaded is not None
    assert reloaded.ssl_dns_mode == "split"
    assert reloaded.ssl_local_dns_domains == ("lan.example", "corp.example")
    copied = manager.duplicate(created.id)
    assert copied.uses_ssl_split_dns() is True
    assert copied.ssl_local_dns_domains == ("lan.example", "corp.example")


def test_old_ssl_profile_json_stays_legacy(tmp_path: Path) -> None:
    from fortigate_vpn_gui.profiles.storage import ProfileStore

    path = tmp_path / "profiles.json"
    path.write_text(
        '{"version": 1, "profiles": [{"id": "legacy", "name": "Office",'
        ' "gateway": "vpn.example.com", "port": 443, "use_sso": true}]}',
        encoding="utf-8",
    )
    loaded = ProfileStore(path).load().profiles[0]
    assert loaded.ssl_dns_mode == "legacy"
    assert loaded.ssl_local_dns_domains == ()


def test_split_dns_requires_capability_and_is_additive() -> None:
    request = connect_request_from_fields(
        gateway="vpn.example.com",
        port=443,
        auth_mode="saml",
        dns={"mode": "split", "local_domains": [_LAN_DOMAIN]},
    )
    assert request.dns is not None
    assert request.dns.is_split() is True
    assert required_helper_capabilities_for_request(request) == {CAPABILITY_SSL_RESOLVED_DNS}
    assert helper_has_capabilities(HELPER_CAPABILITIES, {CAPABILITY_SSL_RESOLVED_DNS})
    assert PROTOCOL_VERSION == 1
    with pytest.raises(HelperProtocolError, match="UNSUPPORTED_FIELD"):
        parse_request_payload(
            {
                "operation": "connect",
                "gateway": "vpn.example.com",
                "port": 443,
                "auth_mode": "saml",
                "dns": {"mode": "split", "servers": [_PUBLIC_DNS]},
            }
        )


def test_dns_payload_rejected_for_ipsec() -> None:
    from fortigate_vpn_gui.profiles.ipsec import default_ipsec_settings

    with pytest.raises(HelperProtocolError, match="INVALID_DNS"):
        connect_request_from_fields(
            gateway="vpn.example.com",
            port=500,
            auth_mode="standard",
            backend="ipsec",
            ipsec=default_ipsec_settings().to_json(),
            dns={"mode": "split"},
        )


def test_argv_split_dns_flags_are_allowlisted() -> None:
    argv = build_helper_argv(
        executable="/usr/local/bin/openfortivpn",
        gateway="vpn.example.com",
        port=443,
        auth_mode="saml",
        disable_peer_dns=True,
    )
    assert argv == [
        "/usr/local/bin/openfortivpn",
        "vpn.example.com:443",
        "--saml-login",
        "--set-dns=0",
        "--pppd-use-peerdns=0",
    ]
    legacy = build_openfortivpn_argv(
        executable="/usr/bin/openfortivpn",
        gateway="vpn.example.com",
        port=443,
    )
    assert "--set-dns=0" not in legacy


def test_set_dns_one_is_rejected() -> None:
    from fortigate_vpn_gui.command import assert_argv_is_controlled

    with pytest.raises(CommandConstructionError, match="arbitrary"):
        assert_argv_is_controlled(["/usr/bin/openfortivpn", "vpn.example.com:443", "--set-dns=1"])
    with pytest.raises(CommandConstructionError, match="arbitrary"):
        assert_argv_is_controlled(
            ["/usr/bin/openfortivpn", "vpn.example.com:443", "--pppd-use-peerdns=1"]
        )


def test_apply_skips_unrouted_public_resolver_and_keeps_vpn_dns(tmp_path: Path) -> None:
    fake = FakeSslResolved(routed=(_VPN_DNS,))
    from fortigate_vpn_gui.helper.protocol import SslDnsSettings

    result = apply_ssl_split_dns(
        interface="ppp0",
        servers=(_VPN_DNS, _PUBLIC_DNS),
        settings=SslDnsSettings(mode="split", local_domains=(_LAN_DOMAIN,)),
        vpn_state_path=tmp_path / "vpn.dns",
        lan_state_path=tmp_path / "lan.dns",
        run=fake.run,
    )
    assert result.applied is True
    assert result.servers == (_VPN_DNS,)
    assert result.skipped_servers == (_PUBLIC_DNS,)
    assert fake.links["ppp0"]["servers"] == [_VPN_DNS]
    assert fake.links["ppp0"]["domains"] == ["~."]
    assert _LAN_DOMAIN in fake.links["enp3s0"]["domains"]
    assert fake.links["enp3s0"]["servers"] == [_LAN_DNS]
    _assert_no_resolvectl_revert(fake.calls)
    assert not any("/etc/resolv.conf" in " ".join(cmd) for cmd in fake.calls)


def test_apply_fails_closed_when_no_dns_is_via_vpn(tmp_path: Path) -> None:
    fake = FakeSslResolved(routed=())
    from fortigate_vpn_gui.helper.protocol import SslDnsSettings

    result = apply_ssl_split_dns(
        interface="ppp0",
        servers=(_PUBLIC_DNS,),
        settings=SslDnsSettings(mode="split"),
        vpn_state_path=tmp_path / "vpn.dns",
        lan_state_path=tmp_path / "lan.dns",
        run=fake.run,
    )
    assert result.applied is False
    assert fake.links["ppp0"]["servers"] == []
    assert "~." not in fake.links["ppp0"]["domains"]


def test_apply_rolls_back_when_lan_domain_overlay_fails(tmp_path: Path) -> None:
    fake = FakeSslResolved(routed=(_VPN_DNS,), fail_lan_domain=True)
    from fortigate_vpn_gui.helper.protocol import SslDnsSettings

    result = apply_ssl_split_dns(
        interface="ppp0",
        servers=(_VPN_DNS,),
        settings=SslDnsSettings(mode="split", local_domains=(_LAN_DOMAIN,)),
        vpn_state_path=tmp_path / "vpn.dns",
        lan_state_path=tmp_path / "lan.dns",
        run=fake.run,
    )
    assert result.applied is False
    assert "~." not in fake.links["ppp0"]["domains"]
    assert fake.links["ppp0"]["servers"] in ([], [_LAN_DNS])
    assert fake.links["enp3s0"]["servers"] == [_LAN_DNS]
    _assert_no_resolvectl_revert(fake.calls)


def test_helper_legacy_ssl_does_not_add_dns_flags() -> None:
    events: list[object] = []
    service = HelperService(
        process_factory=lambda argv, on_output, on_exit, env=None: FakeVpnProcess(
            argv, on_output, on_exit, env=env
        ),
        selector=lambda _saml: _caps(),
    )
    service.set_listener(events.append)
    service.connect(
        connect_request_from_fields(
            gateway="vpn.example.com",
            port=443,
            auth_mode="standard",
        )
    )
    assert service.process is not None
    assert "--set-dns=0" not in service.process.argv
    service.disconnect(wait=True)


def test_helper_split_dns_applies_and_restores(tmp_path: Path, monkeypatch) -> None:
    fake = FakeSslResolved(routed=(_VPN_DNS, _PUBLIC_DNS))
    monkeypatch.setattr("fortigate_vpn_gui.helper.ssl_dns._run", fake.run)
    monkeypatch.setattr("fortigate_vpn_gui.helper.ipsec_dns._run", fake.run)
    held: dict[str, FakeVpnProcess] = {}
    events: list[object] = []

    def factory(argv, on_output, on_exit, env=None):
        proc = FakeVpnProcess(argv, on_output, on_exit, env=env)
        held["proc"] = proc
        return proc

    service = HelperService(
        process_factory=factory,
        selector=lambda _saml: _caps(),
        ssl_dns_state_path=tmp_path / "vpn.dns",
        ssl_lan_dns_state_path=tmp_path / "lan.dns",
    )
    service.set_listener(events.append)
    service.connect(
        connect_request_from_fields(
            gateway="vpn.example.com",
            port=443,
            auth_mode="standard",
            dns={"mode": "split", "local_domains": [_LAN_DOMAIN]},
        )
    )
    proc = held["proc"]
    assert "--set-dns=0" in proc.argv
    assert "--pppd-use-peerdns=0" in proc.argv
    proc.emit(f"INFO: Got addresses: [{_VPN_VIP}], ns [{_VPN_DNS}, {_PUBLIC_DNS}]")
    proc.emit("INFO: Interface ppp0 is UP.")
    proc.emit("INFO: Tunnel is up and running.")
    assert fake.links["ppp0"]["servers"] == [_VPN_DNS, _PUBLIC_DNS]
    assert fake.links["ppp0"]["domains"] == ["~."]
    assert _LAN_DOMAIN in fake.links["enp3s0"]["domains"]
    kinds = [event.kind for event in events]
    assert HelperEventKind.CONNECTED in kinds
    assert HelperEventKind.ERROR not in kinds
    service.disconnect(wait=True)
    assert "~." not in fake.links["ppp0"]["domains"]
    assert fake.links["enp3s0"]["servers"] == [_LAN_DNS]
    _assert_no_resolvectl_revert(fake.calls)
    assert "password" not in str(fake.calls)


def test_helper_split_dns_fails_closed_without_connected(tmp_path: Path, monkeypatch) -> None:
    fake = FakeSslResolved(routed=())
    monkeypatch.setattr("fortigate_vpn_gui.helper.ssl_dns._run", fake.run)
    monkeypatch.setattr("fortigate_vpn_gui.helper.ipsec_dns._run", fake.run)
    held: dict[str, FakeVpnProcess] = {}
    events: list[object] = []

    def factory(argv, on_output, on_exit, env=None):
        proc = FakeVpnProcess(argv, on_output, on_exit, env=env)
        held["proc"] = proc
        return proc

    service = HelperService(
        process_factory=factory,
        selector=lambda _saml: _caps(),
        ssl_dns_state_path=tmp_path / "vpn.dns",
        ssl_lan_dns_state_path=tmp_path / "lan.dns",
    )
    service.set_listener(events.append)
    service.connect(
        connect_request_from_fields(
            gateway="vpn.example.com",
            port=443,
            auth_mode="standard",
            dns={"mode": "split"},
        )
    )
    held["proc"].emit(f"INFO: Got addresses: [{_VPN_VIP}], ns [{_PUBLIC_DNS}, {_PUBLIC_DNS}]")
    held["proc"].emit("INFO: Interface ppp0 is UP.")
    held["proc"].emit("INFO: Tunnel is up and running.")
    kinds = [event.kind for event in events]
    assert HelperEventKind.CONNECTED not in kinds
    assert any(
        event.kind is HelperEventKind.ERROR and event.code == "SSL_DNS_FAILED" for event in events
    )
    assert held["proc"].terminate_called is True
    assert fake.links["ppp0"]["servers"] == []


def test_helper_openfortivpn_exit_restores_split_dns(tmp_path: Path, monkeypatch) -> None:
    fake = FakeSslResolved(routed=(_VPN_DNS,))
    monkeypatch.setattr("fortigate_vpn_gui.helper.ssl_dns._run", fake.run)
    monkeypatch.setattr("fortigate_vpn_gui.helper.ipsec_dns._run", fake.run)
    held: dict[str, FakeVpnProcess] = {}

    def factory(argv, on_output, on_exit, env=None):
        proc = FakeVpnProcess(argv, on_output, on_exit, env=env)
        held["proc"] = proc
        return proc

    service = HelperService(
        process_factory=factory,
        selector=lambda _saml: _caps(),
        ssl_dns_state_path=tmp_path / "vpn.dns",
        ssl_lan_dns_state_path=tmp_path / "lan.dns",
    )
    service.connect(
        connect_request_from_fields(
            gateway="vpn.example.com",
            port=443,
            auth_mode="standard",
            dns={"mode": "split", "local_domains": [_LAN_DOMAIN]},
        )
    )
    proc = held["proc"]
    proc.emit(f"INFO: Got addresses: [{_VPN_VIP}], ns [{_VPN_DNS}]")
    proc.emit("INFO: Interface ppp0 is UP.")
    proc.emit("INFO: Tunnel is up and running.")
    assert fake.links["ppp0"]["domains"] == ["~."]
    proc.finish(1)
    assert "~." not in fake.links["ppp0"]["domains"]
    assert fake.links["enp3s0"]["servers"] == [_LAN_DNS]


def test_ssl_dns_leftover_is_restored_before_next_connect(tmp_path: Path, monkeypatch) -> None:
    fake = FakeSslResolved(routed=(_VPN_DNS,))
    monkeypatch.setattr("fortigate_vpn_gui.helper.ssl_dns._run", fake.run)
    monkeypatch.setattr("fortigate_vpn_gui.helper.ipsec_dns._run", fake.run)
    from fortigate_vpn_gui.helper.protocol import SslDnsSettings

    vpn_state = tmp_path / "vpn.dns"
    lan_state = tmp_path / "lan.dns"
    applied = apply_ssl_split_dns(
        interface="ppp0",
        servers=(_VPN_DNS,),
        settings=SslDnsSettings(mode="split", local_domains=(_LAN_DOMAIN,)),
        vpn_state_path=vpn_state,
        lan_state_path=lan_state,
        run=fake.run,
    )
    assert applied.applied is True
    assert fake.links["ppp0"]["domains"] == ["~."]
    service = HelperService(
        process_factory=lambda argv, on_output, on_exit, env=None: FakeVpnProcess(
            argv, on_output, on_exit, env=env
        ),
        selector=lambda _saml: _caps(),
        ssl_dns_state_path=vpn_state,
        ssl_lan_dns_state_path=lan_state,
    )
    service.connect(
        connect_request_from_fields(
            gateway="vpn.example.com",
            port=443,
            auth_mode="standard",
        )
    )
    assert "~." not in fake.links["ppp0"]["domains"]
    assert fake.links["enp3s0"]["servers"] == [_LAN_DNS]
    service.disconnect(wait=True)


def test_backend_split_dns_fail_closed_maps_dns_failed(monkeypatch) -> None:
    from fortigate_vpn_gui.vpn.models import ConnectionState, VpnErrorCode

    fake = FakeSslResolved(routed=())
    monkeypatch.setattr("fortigate_vpn_gui.helper.ssl_dns._run", fake.run)
    monkeypatch.setattr("fortigate_vpn_gui.helper.ipsec_dns._run", fake.run)
    harness = VpnHarness()
    profile = build_profile(
        name="Office",
        gateway="vpn.example.com",
        ssl_dns_mode="split",
    )
    harness.backend.connect(profile)
    proc = harness.process
    assert proc is not None
    proc.emit(f"INFO: Got addresses: [{_VPN_VIP}], ns [{_PUBLIC_DNS}]")
    proc.emit("INFO: Interface ppp0 is UP.")
    proc.emit("INFO: Tunnel is up and running.")
    snapshot = harness.backend.snapshot()
    assert snapshot.error_code is VpnErrorCode.DNS_FAILED
    assert snapshot.state is ConnectionState.FAILED
    assert fake.links["ppp0"]["servers"] == []
    assert not any("/etc/resolv.conf" in " ".join(cmd) for cmd in fake.calls)


def test_backend_split_dns_without_capability_fails_before_connect() -> None:
    harness = VpnHarness(helper_capabilities=())
    profile = build_profile(
        name="Office",
        gateway="vpn.example.com",
        ssl_dns_mode="split",
        ssl_local_dns_domains=(_LAN_DOMAIN,),
    )
    harness.backend.connect(profile)
    snapshot = harness.backend.snapshot()
    assert snapshot.error_code is not None
    assert snapshot.error_code.value == "helper_capability_mismatch"
    assert harness.process is None or harness.process.started is False


def test_invalid_local_domain_is_rejected() -> None:
    with pytest.raises(Exception, match="local DNS domains"):
        build_profile(
            name="Office",
            gateway="vpn.example.com",
            ssl_dns_mode="split",
            ssl_local_dns_domains="lan.example; rm -rf /",
        )


def _caps():
    from fortigate_vpn_gui.vpn.capabilities import OpenfortivpnCapabilities

    return OpenfortivpnCapabilities(
        executable_path="/usr/local/bin/openfortivpn",
        version="1.24.1",
        supports_saml=True,
        supports_cookie_stdin=True,
        source="test",
    )
