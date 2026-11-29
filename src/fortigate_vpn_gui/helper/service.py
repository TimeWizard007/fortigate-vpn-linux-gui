# SPDX-License-Identifier: GPL-3.0-or-later
"""Privileged helper service: one owned openfortivpn process.

The GUI must not spawn openfortivpn. This service validates structured
requests, builds argv, and owns the child process group.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from subprocess import TimeoutExpired

from fortigate_vpn_gui.helper.argv import build_helper_argv, is_approved_openfortivpn_path
from fortigate_vpn_gui.helper.certificate import (
    CertificateFailureParser,
    is_certificate_validation_failure,
)
from fortigate_vpn_gui.helper.executables import resolve_approved_executable
from fortigate_vpn_gui.helper.ike_ports import (
    IkePortReport,
    format_ike_port_lines,
    inspect_ike_udp_ports,
)
from fortigate_vpn_gui.helper.ipsec_dns import (
    apply_temporary_vpn_dns,
    lookup_interface_for_address,
    parse_dns_server_line,
    parse_virtual_ip_line,
    restore_from_state_path,
)
from fortigate_vpn_gui.helper.ipsec_gateway_route import (
    GatewayHostRoute,
    read_gateway_route_state,
    restore_and_verify_explicit_host_route,
    snapshot_explicit_host_route_with_reason,
    write_gateway_route_state,
)
from fortigate_vpn_gui.helper.ipsec_runtime import (
    IpsecRuntimeFiles,
    create_runtime_dir,
    is_live_swanctl_dir,
    owned_charon_pids,
    recover_owned_ipsec_leftovers,
    settings_from_request,
    stop_owned_leftover_charon,
    wipe_ipsec_runtime,
    wipe_runtime_dir,
    write_ipsec_runtime,
)
from fortigate_vpn_gui.helper.protocol import (
    BACKEND_IPSEC,
    HELPER_CAPABILITIES,
    HELPER_VERSION,
    PROTOCOL_VERSION,
    ConnectRequest,
    HelperError,
    HelperEvent,
    HelperEventKind,
    HelperProtocolError,
    SslDnsSettings,
)
from fortigate_vpn_gui.helper.ssl_dns import (
    LIVE_SSL_DNS_STATE,
    LIVE_SSL_LAN_DNS_STATE,
    apply_ssl_split_dns,
    parse_openfortivpn_addresses_line,
    parse_openfortivpn_interface_line,
    recover_ssl_dns_leftovers,
    resolve_ssl_vpn_interface,
    restore_ssl_split_dns,
)
from fortigate_vpn_gui.helper.validation import parse_credentials_payload, parse_request_line
from fortigate_vpn_gui.vpn.capabilities import (
    OpenfortivpnCapabilities,
    format_saml_unsupported_message,
)
from fortigate_vpn_gui.vpn.classify import (
    IKE_PORT_CONFLICT_MESSAGE,
    OutputHint,
    classify_ipsec_initiate_logs,
    classify_output,
    initiate_failure_report,
)
from fortigate_vpn_gui.vpn.ipsec.charon_noise import is_benign_charon_noise
from fortigate_vpn_gui.vpn.ipsec.commands import (
    STRONGSWAN_CONF_ENV,
    build_charon_argv,
    build_charon_environment,
    build_swanctl_environment,
    build_swanctl_initiate_argv,
    build_swanctl_load_argv,
    build_swanctl_terminate_argv,
)
from fortigate_vpn_gui.vpn.ipsec.detect import (
    discover_ipsec_backend,
    is_approved_charon_path,
    is_approved_swanctl_path,
)
from fortigate_vpn_gui.vpn.ipsec.forticlient_vid import (
    AUTH_OMIT_PLAN_LOG,
    CP_REQUEST_PLAN_LOG,
    EAP_LOCAL_PLAN_LOG,
    EAP_ONLY_OMIT_PLAN_LOG,
    INITIAL_CONTACT_PLAN_LOG,
    LICENSE_INFO_BUILD_FAILED_MESSAGE,
    LICENSE_NOTIFY_LENGTH_LOG,
    LICENSE_NOTIFY_PLAN_LOG,
    LICENSE_NOTIFY_REPOSITION_PLAN_LOG,
    MSG_ID_SYN_SUP_OMIT_PLAN_LOG,
    PLUGIN_MISSING_MESSAGE,
    SPLIT_INCLUDE_PLAN_LOG,
    VID_COUNT_LOG,
    VID_ENABLED_LOG,
    plugin_is_installed,
    should_emit_forticlient_vids,
)
from fortigate_vpn_gui.vpn.ipsec.secrets import IpsecCredentials
from fortigate_vpn_gui.vpn.ipsec.split_include import (
    SplitIncludeInfo,
    merge_split_include_info,
    parse_split_include_log_line,
)
from fortigate_vpn_gui.vpn.log_redaction import redact_log_line
from fortigate_vpn_gui.vpn.process import ProcessFactory, VpnProcess, default_process_factory
from fortigate_vpn_gui.vpn.saml_parse import SamlEventKind, parse_saml_output
from fortigate_vpn_gui.vpn.url_safety import InvalidAuthUrl, validate_auth_url

Selector = Callable[[bool], OpenfortivpnCapabilities | None]
HelperListener = Callable[[HelperEvent], None]
SwanctlRunner = Callable[..., "SwanctlCommandResult"]
ViciWait = Callable[[Path, float], bool]
IkePortProbe = Callable[..., IkePortReport]
CHARON_VICI_WAIT_SECONDS = 5.0
CHARON_READY_POLL_SECONDS = 0.05
_IPSEC_STARTUP_LOG_LIMIT = 32


@dataclass(frozen=True)
class SwanctlCommandResult:
    """Captured swanctl output. Must never be logged unredacted."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


class HelperService:
    """In-process helper used by the privileged main loop and by tests."""

    def __init__(
        self,
        *,
        process_factory: ProcessFactory = default_process_factory,
        selector: Selector | None = None,
        listener: HelperListener | None = None,
        grace_seconds: float = 5.0,
        ipsec_discover: Callable[[], object] | None = None,
        runtime_dir_factory: Callable[[], object] | None = None,
        swanctl_runner: SwanctlRunner | None = None,
        vici_wait: ViciWait | None = None,
        ike_port_probe: IkePortProbe | None = None,
        ssl_dns_state_path: Path | None = None,
        ssl_lan_dns_state_path: Path | None = None,
    ) -> None:
        self._factory = process_factory
        self._selector = selector if selector is not None else _default_selector
        self._listener = listener
        self._grace_seconds = grace_seconds
        self._ipsec_discover = ipsec_discover or discover_ipsec_backend
        self._runtime_dir_factory = runtime_dir_factory or create_runtime_dir
        self._swanctl_runner = swanctl_runner or default_swanctl_runner
        self._vici_wait = vici_wait or wait_for_unix_socket
        self._ike_port_probe = ike_port_probe or inspect_ike_udp_ports
        self._lock = threading.Lock()
        self._process: VpnProcess | None = None
        self._argv: tuple[str, ...] = ()
        self._capabilities: OpenfortivpnCapabilities | None = None
        self._cert_parser = CertificateFailureParser()
        self._saml = False
        self._emitted_cert_sha: str | None = None
        self._connected_emitted = False
        self._saml_url_emitted = False
        self._pending_ipsec: ConnectRequest | None = None
        self._ipsec_runtime: Path | None = None
        self._ipsec_files: IpsecRuntimeFiles | None = None
        self._ipsec_swanctl: str | None = None
        self._ipsec_cancel = threading.Event()
        self._ipsec_worker: threading.Thread | None = None
        self._ipsec_startup_logs: list[str] = []
        self._ipsec_start_error_emitted = False
        self._swanctl_cli_error_logged = False
        self._ipsec_dns_servers: list[str] = []
        self._ipsec_dns_domains: list[str] = []
        self._ipsec_vip: str | None = None
        self._ipsec_dns_applied = False
        self._ipsec_split: SplitIncludeInfo | None = None
        self._gateway_route: GatewayHostRoute | None = None
        self._teardown_lock = threading.Lock()
        self._ipsec_teardown_done = False
        self._ssl_dns_state_path = ssl_dns_state_path or LIVE_SSL_DNS_STATE
        self._ssl_lan_dns_state_path = ssl_lan_dns_state_path or LIVE_SSL_LAN_DNS_STATE
        self._ssl_dns: SslDnsSettings | None = None
        self._ssl_dns_servers: list[str] = []
        self._ssl_vip: str | None = None
        self._ssl_iface: str | None = None
        self._ssl_dns_applied = False
        self._ssl_dns_teardown_done = False

    def set_listener(self, listener: HelperListener | None) -> None:
        self._listener = listener

    @property
    def process(self) -> VpnProcess | None:
        return self._process

    def is_running(self) -> bool:
        with self._lock:
            return self._process is not None and self._process.poll() is None

    def pid(self) -> int | None:
        with self._lock:
            if self._process is None:
                return None
            return self._process.pid

    def argv(self) -> tuple[str, ...]:
        with self._lock:
            return self._argv

    def wait_for_ipsec_setup(self, timeout: float = 2.0) -> None:
        """Join the background swanctl load/initiate worker (tests)."""
        worker = self._ipsec_worker
        if worker is not None:
            worker.join(timeout=timeout)

    def handle_line(self, line: str) -> HelperEvent | None:
        """Handle one JSON-lines request. Returns an immediate event if any."""
        operation, request, request_id = parse_request_line(line)
        if operation == "hello":
            event = HelperEvent(
                kind=HelperEventKind.HELLO,
                request_id=request_id,
                helper_version=HELPER_VERSION,
                protocol_version=PROTOCOL_VERSION,
                capabilities=HELPER_CAPABILITIES,
            )
            self._emit(event)
            return event
        if operation == "status":
            return self.status(request_id=request_id)
        if operation == "disconnect":
            self.disconnect()
            event = HelperEvent(
                kind=HelperEventKind.ACK,
                request_id=request_id,
                state="disconnecting",
            )
            self._emit(event)
            return event
        if operation == "connect":
            assert request is not None
            if request.backend == BACKEND_IPSEC:
                self._pending_ipsec = request
                event = HelperEvent(
                    kind=HelperEventKind.ACK,
                    request_id=request_id,
                    state="starting",
                    backend=BACKEND_IPSEC,
                )
                self._emit(event)
                return event
            self.connect(request)
            event = HelperEvent(kind=HelperEventKind.ACK, request_id=request_id, state="starting")
            self._emit(event)
            return event
        if operation == "credentials":
            pending = self._pending_ipsec
            self._pending_ipsec = None
            if pending is None:
                raise HelperProtocolError(
                    "INVALID_CREDENTIALS",
                    "Credentials were sent without an IPsec connect request.",
                )
            payload = json.loads(line)
            credentials = parse_credentials_payload(payload)
            self.connect(pending, credentials=credentials)
            event = HelperEvent(
                kind=HelperEventKind.ACK,
                request_id=request_id,
                state="starting",
                backend=BACKEND_IPSEC,
            )
            self._emit(event)
            return event
        raise HelperProtocolError("UNSUPPORTED_OPERATION", "Unsupported helper operation.")

    def connect(
        self,
        request: ConnectRequest,
        credentials: IpsecCredentials | None = None,
    ) -> None:
        """Start the selected VPN backend for a validated request."""
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                raise HelperProtocolError(
                    "ALREADY_CONNECTED",
                    "A privileged VPN process is already running.",
                )
        leftover = recover_owned_ipsec_leftovers()
        if leftover.has_owned_leftover:
            self._on_output("Found leftover application-owned IPsec state before connect.")
        ssl_dns_leftover = recover_ssl_dns_leftovers(
            vpn_state_path=self._ssl_dns_state_path,
            lan_state_path=self._ssl_lan_dns_state_path,
        )
        if ssl_dns_leftover is not None:
            self._on_output("Found leftover SSL DNS overlay before connect.")
        if request.backend == BACKEND_IPSEC:
            self._connect_ipsec(request, credentials)
            return
        self._connect_openfortivpn(request)

    def _connect_openfortivpn(self, request: ConnectRequest) -> None:
        """Start openfortivpn for a validated SSL VPN request."""
        capabilities = self._selector(request.auth_mode == "saml")
        if capabilities is None:
            if request.auth_mode == "saml":
                fallback = self._selector(False)
                if fallback is not None:
                    raise HelperError(
                        "SSO_NOT_SUPPORTED",
                        format_saml_unsupported_message(fallback.version),
                    )
            raise HelperError("OPENFORTIVPN_MISSING", "openfortivpn executable was not found.")
        if not is_approved_openfortivpn_path(capabilities.executable_path):
            raise HelperProtocolError(
                "INVALID_EXECUTABLE",
                "Refusing to execute a binary that is not an approved openfortivpn path.",
            )
        split_dns = request.dns is not None and request.dns.is_split()
        argv = build_helper_argv(
            executable=capabilities.executable_path,
            gateway=request.gateway,
            port=request.port,
            auth_mode=request.auth_mode,
            trusted_certificate_fingerprint=request.trusted_certificate_fingerprint,
            disable_peer_dns=split_dns,
        )
        self._cert_parser.reset()
        self._saml = request.auth_mode == "saml"
        self._emitted_cert_sha = None
        self._connected_emitted = False
        self._saml_url_emitted = False
        with self._lock:
            self._ssl_dns = request.dns if split_dns else None
            self._ssl_dns_servers = []
            self._ssl_vip = None
            self._ssl_iface = None
            self._ssl_dns_applied = False
            self._ssl_dns_teardown_done = False
        with self._lock:
            self._argv = tuple(argv)
            self._capabilities = capabilities
        process = self._spawn_owned_process(argv)
        try:
            process.start()
        except OSError as exc:
            raise HelperError("FAILED_TO_START", "openfortivpn failed to start.") from exc
        with self._lock:
            self._process = process
        self._emit(
            HelperEvent(
                kind=HelperEventKind.STARTED,
                pid=process.pid,
                argv=tuple(argv),
                selected_executable=capabilities.executable_path,
                openfortivpn_version=capabilities.version,
                supports_saml=capabilities.supports_saml,
                state="starting",
                backend="openfortivpn",
            )
        )

    def _connect_ipsec(
        self,
        request: ConnectRequest,
        credentials: IpsecCredentials | None,
    ) -> None:
        """Start a private charon instance and load/initiate via swanctl."""
        if credentials is None:
            raise HelperProtocolError(
                "INVALID_CREDENTIALS",
                "IPsec connect requires a pre-shared key and user credentials.",
            )
        settings = settings_from_request(request.ipsec)
        if not settings.is_supported():
            raise HelperError("UNSUPPORTED_IPSEC", settings.support_summary())
        capabilities = self._ipsec_discover()
        charon = getattr(capabilities, "charon_path", None)
        swanctl = getattr(capabilities, "swanctl_path", None)
        if not getattr(capabilities, "available", False) or not charon or not swanctl:
            raise HelperError(
                "IPSEC_BACKEND_MISSING",
                "strongSwan (charon/swanctl) was not found. Install the distribution "
                "strongSwan packages; they are not bundled with this application.",
            )
        if not is_approved_charon_path(str(charon)) or not is_approved_swanctl_path(str(swanctl)):
            raise HelperProtocolError(
                "INVALID_EXECUTABLE",
                "Refusing to execute a binary that is not an approved IPsec path.",
            )
        self._fail_if_unrelated_ike_ports()
        runtime_dir = Path(str(self._runtime_dir_factory()))
        sso = should_emit_forticlient_vids(settings)
        self._capture_gateway_host_route(request.gateway)
        try:
            files = write_ipsec_runtime(
                gateway=request.gateway,
                port=request.port,
                settings=settings,
                credentials=credentials,
                runtime_dir=runtime_dir,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            self._finalize_ipsec_teardown(None)
            wipe_runtime_dir(runtime_dir)
            if sso:
                raise HelperError(
                    "IPSEC_DAEMON_START_FAILED",
                    LICENSE_INFO_BUILD_FAILED_MESSAGE,
                ) from exc
            raise
        credentials.wipe()
        self._persist_gateway_host_route(files)
        if sso:
            if is_live_swanctl_dir(runtime_dir) and not plugin_is_installed():
                self._finalize_ipsec_teardown(files)
                raise HelperError("IPSEC_DAEMON_START_FAILED", PLUGIN_MISSING_MESSAGE)
            if files.license_info is None or not files.license_info.is_file():
                self._finalize_ipsec_teardown(files)
                raise HelperError("IPSEC_DAEMON_START_FAILED", LICENSE_INFO_BUILD_FAILED_MESSAGE)
            try:
                payload_len = files.license_info.stat().st_size
            except OSError as exc:
                self._finalize_ipsec_teardown(files)
                raise HelperError(
                    "IPSEC_DAEMON_START_FAILED",
                    LICENSE_INFO_BUILD_FAILED_MESSAGE,
                ) from exc
            self._on_output(VID_ENABLED_LOG)
            self._on_output(VID_COUNT_LOG)
            self._on_output(EAP_ONLY_OMIT_PLAN_LOG)
            self._on_output(MSG_ID_SYN_SUP_OMIT_PLAN_LOG)
            self._on_output(INITIAL_CONTACT_PLAN_LOG)
            self._on_output(LICENSE_NOTIFY_PLAN_LOG)
            self._on_output(f"{LICENSE_NOTIFY_LENGTH_LOG}{payload_len}")
            self._on_output(LICENSE_NOTIFY_REPOSITION_PLAN_LOG)
            self._on_output(AUTH_OMIT_PLAN_LOG)
            self._on_output(EAP_LOCAL_PLAN_LOG)
            self._on_output(CP_REQUEST_PLAN_LOG)
            self._on_output(SPLIT_INCLUDE_PLAN_LOG)
        try:
            argv = build_charon_argv(str(charon))
            env = build_charon_environment(str(files.strongswan_conf))
        except ValueError as exc:
            self._finalize_ipsec_teardown(files)
            raise HelperProtocolError("INVALID_EXECUTABLE", str(exc)) from exc
        self._cert_parser.reset()
        self._saml = False
        self._emitted_cert_sha = None
        self._connected_emitted = False
        self._saml_url_emitted = False
        self._ipsec_cancel.clear()
        with self._lock:
            self._argv = tuple(argv)
            self._ipsec_runtime = runtime_dir
            self._ipsec_files = files
            self._ipsec_swanctl = str(swanctl)
            self._ipsec_startup_logs = []
            self._ipsec_start_error_emitted = False
            self._swanctl_cli_error_logged = False
            self._ipsec_dns_servers = []
            self._ipsec_dns_domains = []
            self._ipsec_vip = None
            self._ipsec_dns_applied = False
            self._ipsec_split = None
        with self._teardown_lock:
            self._ipsec_teardown_done = False
        process = self._spawn_owned_process(argv, env=env)
        try:
            process.start()
        except OSError as exc:
            self._finalize_ipsec_teardown(files)
            with self._lock:
                self._ipsec_runtime = None
                self._ipsec_files = None
                self._ipsec_swanctl = None
            raise HelperError(
                "IPSEC_DAEMON_START_FAILED",
                "The IPsec daemon failed to start.",
            ) from exc
        with self._lock:
            self._process = process
        self._emit(
            HelperEvent(
                kind=HelperEventKind.STARTED,
                pid=process.pid,
                argv=tuple(argv),
                selected_executable=str(charon),
                state="starting",
                backend=BACKEND_IPSEC,
            )
        )
        worker = threading.Thread(
            target=self._ipsec_bring_up,
            args=(files, str(swanctl)),
            name="helper-ipsec-bringup",
            daemon=True,
        )
        self._ipsec_worker = worker
        worker.start()

    def disconnect(self, *, wait: bool = True, grace_seconds: float | None = None) -> None:
        """SIGTERM the process group, then SIGKILL if it does not exit."""
        grace = self._grace_seconds if grace_seconds is None else grace_seconds
        self._ipsec_cancel.set()
        self._ipsec_terminate_sa()
        with self._lock:
            process = self._process
            files = self._ipsec_files
        if process is None:
            self._restore_ssl_dns()
            self._finalize_ipsec_teardown(files)
            stop_owned_leftover_charon()
            with self._lock:
                self._ipsec_runtime = None
                self._ipsec_files = None
                self._ipsec_swanctl = None
            return
        process.terminate()
        if not wait:
            worker = threading.Thread(
                target=self._await_stop,
                args=(process, grace, files),
                name="helper-stop",
                daemon=True,
            )
            worker.start()
            return
        self._await_stop(process, grace, files)

    def status(self, request_id: str | None = None) -> HelperEvent:
        event = HelperEvent(
            kind=HelperEventKind.STATUS,
            request_id=request_id,
            running=self.is_running(),
            pid=self.pid(),
            argv=self.argv(),
            helper_version=HELPER_VERSION,
            protocol_version=PROTOCOL_VERSION,
        )
        self._emit(event)
        return event

    def _await_stop(
        self, process: VpnProcess, grace: float, files: IpsecRuntimeFiles | None
    ) -> None:
        try:
            process.wait(timeout=grace)
        except TimeoutExpired:
            process.kill()
            try:
                process.wait(timeout=2)
            except (TimeoutExpired, Exception):
                pass
        except Exception:
            process.kill()
            try:
                process.wait(timeout=2)
            except (TimeoutExpired, Exception):
                pass
        self._restore_ssl_dns()
        self._finalize_ipsec_teardown(files)
        stop_owned_leftover_charon()

    def _on_output(self, line: str) -> None:
        redacted = redact_log_line(line)
        if is_benign_charon_noise(redacted):
            return
        with self._lock:
            if self._ipsec_files is not None and not self._connected_emitted:
                self._ipsec_startup_logs.append(redacted)
                overflow = len(self._ipsec_startup_logs) - _IPSEC_STARTUP_LOG_LIMIT
                if overflow > 0:
                    del self._ipsec_startup_logs[:overflow]
        self._emit(HelperEvent(kind=HelperEventKind.LOG, line=redacted))
        self._note_ssl_dns_line(redacted)
        self._note_ipsec_dns_line(redacted)
        cert = self._cert_parser.feed(line)
        if is_certificate_validation_failure(line) or cert is not None:
            info = cert or self._cert_parser.snapshot()
            if info is not None and info.sha256 != self._emitted_cert_sha:
                self._emitted_cert_sha = info.sha256
                self._emit(
                    HelperEvent(
                        kind=HelperEventKind.CERTIFICATE,
                        certificate=info,
                        line=redacted,
                    )
                )
        if classify_output(redacted) is OutputHint.CONNECTED and not self._connected_emitted:
            self._connected_emitted = True
            if not self._apply_ssl_dns_or_fail():
                return
            self._apply_ipsec_dns()
            self._emit(HelperEvent(kind=HelperEventKind.CONNECTED, line=redacted))
        if not self._saml:
            return
        parsed = parse_saml_output(line)
        if parsed.kind is SamlEventKind.AUTH_URL and parsed.url:
            try:
                url = str(validate_auth_url(parsed.url))
            except InvalidAuthUrl:
                self._emit(
                    HelperEvent(
                        kind=HelperEventKind.ERROR,
                        code="INVALID_AUTH_URL",
                        message="openfortivpn produced a sign-in URL that is not safe to open.",
                    )
                )
                return
            if self._saml_url_emitted:
                return
            self._saml_url_emitted = True
            self._emit(HelperEvent(kind=HelperEventKind.SAML_URL, url=url))
            return
        if parsed.kind is SamlEventKind.LISTENER_READY:
            self._emit(HelperEvent(kind=HelperEventKind.SAML_LISTENER))
            return
        if parsed.kind is SamlEventKind.WAITING:
            self._emit(HelperEvent(kind=HelperEventKind.SAML_WAITING))
            return
        if parsed.kind is SamlEventKind.SUCCESS:
            self._emit(HelperEvent(kind=HelperEventKind.SAML_SUCCESS))
            return
        if parsed.kind is SamlEventKind.FAILURE:
            self._emit(HelperEvent(kind=HelperEventKind.SAML_FAILURE))

    def _on_exit(self, code: int) -> None:
        with self._lock:
            self._process = None
            argv = self._argv
            self._argv = ()
            runtime = self._ipsec_runtime
            files = self._ipsec_files
            was_ipsec = runtime is not None or files is not None
            connected = self._connected_emitted
            cancelled = self._ipsec_cancel.is_set()
            startup_logs = list(self._ipsec_startup_logs)
            already_emitted = self._ipsec_start_error_emitted
            should_fail = was_ipsec and not connected and not cancelled and not already_emitted
            if should_fail:
                self._ipsec_start_error_emitted = True
            self._ipsec_startup_logs = []
            self._ipsec_dns_servers = []
            self._ipsec_dns_domains = []
            self._ipsec_vip = None
            self._ipsec_dns_applied = False
            self._ipsec_split = None
            self._ssl_dns = None
            self._ssl_dns_servers = []
            self._ssl_vip = None
            self._ssl_iface = None
            self._ssl_dns_applied = False
        self._restore_ssl_dns()
        self._finalize_ipsec_teardown(files)
        stop_owned_leftover_charon()
        if should_fail:
            self._emit(
                HelperEvent(
                    kind=HelperEventKind.ERROR,
                    code="IPSEC_DAEMON_START_FAILED",
                    message=_charon_exit_message(code, startup_logs),
                )
            )
        self._emit(HelperEvent(kind=HelperEventKind.EXIT, exit_code=code, argv=argv))

    def _ipsec_bring_up(self, files: IpsecRuntimeFiles, swanctl: str) -> None:
        """Load swanctl.conf and initiate the CHILD SA without blocking JSON-lines."""
        if self._ipsec_cancel.is_set():
            return
        with self._lock:
            owned = self._process

        def poll_exit() -> int | None:
            if owned is not None:
                return owned.poll()
            with self._lock:
                current = self._process
            if current is None:
                return 1
            return current.poll()

        outcome = wait_for_charon_ready(
            files.vici_socket,
            CHARON_VICI_WAIT_SECONDS,
            poll_exit=poll_exit,
            socket_wait=self._vici_wait,
            cancelled=self._ipsec_cancel.is_set,
        )
        if outcome == "cancelled":
            return
        if outcome == "exited":
            # `_on_exit` owns IPSEC_DAEMON_START_FAILED so last charon output is
            # kept. Emitting here raced: poll() becomes non-None before `_on_exit`
            # copies startup logs, and disconnect() could mark the exit cancelled.
            return
        if outcome == "timeout":
            self._emit_ipsec_daemon_start_failed(
                "The IPsec daemon did not open its control socket."
            )
            self.disconnect(wait=False)
            return
        if self._ipsec_cancel.is_set():
            return
        try:
            load_argv = build_swanctl_load_argv(swanctl, str(files.swanctl_conf))
            initiate_argv = build_swanctl_initiate_argv(swanctl)
        except ValueError as exc:
            self._emit(
                HelperEvent(kind=HelperEventKind.ERROR, code="INVALID_EXECUTABLE", message=str(exc))
            )
            self.disconnect(wait=False)
            return
        load = self._run_swanctl(load_argv, timeout=10.0)
        if load.returncode != 0:
            self._emit(
                HelperEvent(
                    kind=HelperEventKind.ERROR,
                    code="FAILED_TO_START",
                    message="IPsec configuration could not be loaded.",
                )
            )
            self.disconnect(wait=False)
            return
        if self._ipsec_cancel.is_set():
            return
        initiate = self._run_swanctl(initiate_argv, timeout=60.0)
        if initiate.returncode != 0:
            self._emit_ipsec_initiate_failed()
            self.disconnect(wait=False)
            return
        if not self._connected_emitted:
            self._connected_emitted = True
            self._apply_ipsec_dns()
            self._emit(
                HelperEvent(
                    kind=HelperEventKind.CONNECTED,
                    line="IPsec CHILD SA established",
                )
            )

    def _ipsec_terminate_sa(self) -> None:
        with self._lock:
            files = self._ipsec_files
            swanctl = self._ipsec_swanctl
        if files is None or not swanctl:
            return
        try:
            argv = build_swanctl_terminate_argv(swanctl)
        except ValueError:
            return
        self._run_swanctl(argv, timeout=5.0)

    def _fail_if_unrelated_ike_ports(self) -> None:
        """Fail before writing secrets when an unrelated IKE daemon owns 500/4500."""
        owned = owned_charon_pids()
        try:
            report = self._ike_port_probe(owned_pids=owned)
        except TypeError:
            report = self._ike_port_probe()
        if not report.unrelated_conflict(owned):
            return
        for line in format_ike_port_lines(report):
            self._on_output(line)
        raise HelperError("IKE_PORT_IN_USE", IKE_PORT_CONFLICT_MESSAGE)

    def _run_swanctl(self, argv: list[str], *, timeout: float) -> SwanctlCommandResult:
        env = None
        with self._lock:
            files = self._ipsec_files
        if files is not None:
            try:
                env = build_swanctl_environment(str(files.swanctl_client_conf))
            except ValueError:
                env = None
        try:
            result = self._swanctl_runner(argv, timeout, env=env)
        except TypeError:
            result = self._swanctl_runner(argv, timeout)
        useful = [
            line
            for stream in (result.stdout, result.stderr)
            for line in stream.splitlines()
            if line and not _is_swanctl_usage_line(line)
        ]
        cli_error = any(_is_swanctl_cli_parse_line(line) for line in useful)
        with self._lock:
            skip_repeat = cli_error and self._swanctl_cli_error_logged
            if cli_error:
                self._swanctl_cli_error_logged = True
        if skip_repeat:
            return result
        for line in useful:
            self._on_output(line)
        return result

    def _note_ssl_dns_line(self, line: str) -> None:
        addresses = parse_openfortivpn_addresses_line(line)
        iface = parse_openfortivpn_interface_line(line)
        if addresses is None and iface is None:
            return
        with self._lock:
            if addresses is not None:
                for server in addresses.dns_servers:
                    if server not in self._ssl_dns_servers:
                        self._ssl_dns_servers.append(server)
                if addresses.vip:
                    self._ssl_vip = addresses.vip
            if iface is not None:
                self._ssl_iface = iface

    def _apply_ssl_dns_or_fail(self) -> bool:
        """Apply Split DNS after the tunnel is up. Fail closed on overlay errors."""
        with self._lock:
            settings = self._ssl_dns
            if settings is None or not settings.is_split():
                return True
            if self._ssl_dns_applied:
                return True
            servers = tuple(self._ssl_dns_servers)
            vip = self._ssl_vip
            logged_iface = self._ssl_iface
            vpn_state = self._ssl_dns_state_path
            lan_state = self._ssl_lan_dns_state_path
        interface = resolve_ssl_vpn_interface(logged_interface=logged_iface, vip=vip)
        if not interface or not servers:
            self._on_output(
                "SSL Split DNS could not be applied: FortiGate DNS or VPN interface was missing."
            )
            self._fail_ssl_dns("VPN DNS servers or the VPN interface could not be determined.")
            return False
        result = apply_ssl_split_dns(
            interface=interface,
            servers=servers,
            settings=settings,
            vpn_state_path=vpn_state,
            lan_state_path=lan_state,
        )
        if not result.applied:
            self._on_output(f"SSL Split DNS could not be applied: {result.detail}")
            self._fail_ssl_dns(result.detail)
            return False
        with self._lock:
            self._ssl_dns_applied = True
            self._ssl_iface = result.interface or interface
        joined = ", ".join(result.servers)
        skipped = ", ".join(result.skipped_servers) if result.skipped_servers else "(none)"
        self._on_output(
            f"applied VPN DNS {joined} on {result.interface} mode=split domains=~. "
            f"skipped-unrouted={skipped}"
        )
        if result.lan_interface and settings.local_domains:
            local = ", ".join(settings.local_domains)
            self._on_output(f"applied local DNS domains {local} on {result.lan_interface}")
        return True

    def _fail_ssl_dns(self, detail: str) -> None:
        """Drop the tunnel instead of leaking queries to the LAN resolver."""
        self._emit(
            HelperEvent(
                kind=HelperEventKind.ERROR,
                code="SSL_DNS_FAILED",
                message=detail or "VPN DNS could not be applied.",
            )
        )
        self.disconnect(wait=False)

    def _restore_ssl_dns(self) -> None:
        with self._teardown_lock:
            if self._ssl_dns_teardown_done:
                return
            self._ssl_dns_teardown_done = True
        result = restore_ssl_split_dns(
            vpn_state_path=self._ssl_dns_state_path,
            lan_state_path=self._ssl_lan_dns_state_path,
        )
        with self._lock:
            self._ssl_dns_applied = False
        if result is None:
            return
        status = "verified" if result.verified else "unverified"
        self._on_output(f"SSL DNS cleanup {status}: {result.detail}")

    def _note_ipsec_dns_line(self, line: str) -> None:
        dns = parse_dns_server_line(line)
        vip = parse_virtual_ip_line(line)
        split = parse_split_include_log_line(line)
        if dns is None and vip is None and split is None:
            return
        with self._lock:
            if dns is not None and dns not in self._ipsec_dns_servers:
                self._ipsec_dns_servers.append(dns)
            if vip is not None:
                self._ipsec_vip = vip
            if split is not None:
                self._ipsec_split = merge_split_include_info(self._ipsec_split, split)
                for server in split.dns_servers:
                    if server not in self._ipsec_dns_servers:
                        self._ipsec_dns_servers.append(server)
                if split.dns_domains:
                    self._ipsec_dns_domains = list(split.dns_domains)
            connected = self._connected_emitted
        if connected:
            self._apply_ipsec_dns()

    def _apply_ipsec_dns(self) -> None:
        with self._lock:
            if self._ipsec_dns_applied:
                return
            servers = tuple(self._ipsec_dns_servers)
            vip = self._ipsec_vip
            files = self._ipsec_files
            split = self._ipsec_split
            domains = tuple(self._ipsec_dns_domains)
        if not servers or files is None:
            return
        interface = lookup_interface_for_address(vip) if vip else None
        if not interface:
            return
        catch_all = True if split is None else split.catch_all_dns
        dns_domains = domains if split is None else split.dns_domains
        try:
            state = apply_temporary_vpn_dns(
                interface,
                servers,
                files.dns_state,
                domains=dns_domains,
                catch_all=catch_all,
            )
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            self._on_output(f"VPN DNS could not be applied via resolvectl: {exc}")
            return
        with self._lock:
            self._ipsec_dns_applied = True
        pre = state.pre_vpn
        if pre is not None:
            pre_servers = ", ".join(pre.servers) if pre.servers else "(none)"
            pre_domains = ", ".join(pre.domains) if pre.domains else "(none)"
            nm = "yes" if state.nm_managed else "no"
            self._on_output(
                "preserved pre-VPN DNS on "
                f"{interface}: servers={pre_servers} domains={pre_domains} nm-managed={nm}"
            )
        joined = ", ".join(servers)
        mode = "full-tunnel" if catch_all else "split"
        if catch_all:
            domain_text = "~."
        elif dns_domains:
            domain_text = ", ".join(dns_domains)
        else:
            domain_text = "(none)"
        self._on_output(
            f"applied VPN DNS {joined} on {interface} mode={mode} domains={domain_text}"
        )
        if split is not None:
            prefixes = ",".join(split.prefixes) if split.prefixes else "(none)"
            self._on_output(
                "FortiClient compatibility: split-include "
                f"count={len(split.prefixes)} prefixes={prefixes} "
                f"source={split.source} tunnel-mode={split.tunnel_mode}"
            )

    def _capture_gateway_host_route(self, gateway: str) -> None:
        """Snapshot an explicit pre-VPN /32 before any leftover DNS restore."""
        with self._teardown_lock:
            self._ipsec_teardown_done = False
        route, reason = snapshot_explicit_host_route_with_reason(gateway)
        with self._lock:
            self._gateway_route = route
        if route is None:
            self._on_output(f"Gateway route snapshot unavailable: {reason}")
            return
        via = route.via if route.via else "none"
        self._on_output(
            "Gateway route snapshot captured: "
            f"endpoint={route.destination} via={via} dev={route.device}"
        )

    def _persist_gateway_host_route(self, files: IpsecRuntimeFiles) -> None:
        with self._lock:
            route = self._gateway_route
        if route is None or files.gateway_route is None:
            return
        write_gateway_route_state(files.gateway_route, route)

    def _finalize_ipsec_teardown(self, files: IpsecRuntimeFiles | None) -> None:
        """Run DNS/`nmcli` then restore the endpoint /32 exactly once.

        Must run after private charon has exited so VIP removal cannot race
        a later NetworkManager reapply past this restore. The /32 restore
        is last and still runs if DNS restore raises.
        """
        with self._teardown_lock:
            if self._ipsec_teardown_done:
                return
            with self._lock:
                route = self._gateway_route
                target = files if files is not None else self._ipsec_files
            if route is None and target is not None and target.gateway_route is not None:
                route = read_gateway_route_state(target.gateway_route)
            try:
                if target is not None:
                    self._restore_ipsec_dns(target)
            finally:
                try:
                    if route is not None:
                        self._on_output("Gateway route restore starting")
                        result = restore_and_verify_explicit_host_route(route)
                        if result.verified:
                            via = route.via if route.via else "none"
                            self._on_output("Gateway route restore completed")
                            self._on_output(
                                "Gateway route restore verified: "
                                f"endpoint={route.destination} via={via} "
                                f"dev={route.device}"
                            )
                        else:
                            self._on_output(f"Gateway route restore failed: {result.detail}")
                finally:
                    wipe_ipsec_runtime(target)
                    with self._lock:
                        self._gateway_route = None
                        if (
                            files is None
                            or self._ipsec_files is files
                            or target is self._ipsec_files
                        ):
                            self._ipsec_runtime = None
                            self._ipsec_files = None
                            self._ipsec_swanctl = None
                    self._ipsec_teardown_done = True

    def _restore_ipsec_dns(self, files: IpsecRuntimeFiles | None = None) -> None:
        with self._lock:
            target = files if files is not None else self._ipsec_files
            self._ipsec_dns_applied = False
        if target is None:
            return
        result = restore_from_state_path(target.dns_state)
        if result is None:
            return
        status = "verified" if result.verified else "unverified"
        self._on_output(f"IPsec DNS cleanup {status}: {result.detail}")
        summary = " | ".join(
            line.strip() for line in (result.status_text or "").splitlines()[:12] if line.strip()
        )
        if summary:
            self._on_output(f"resolvectl status after DNS cleanup: {summary}")

    def _spawn_owned_process(
        self, argv: list[str], *, env: dict[str, str] | None = None
    ) -> VpnProcess:
        try:
            return self._factory(argv, self._on_output, self._on_exit, env=env)
        except TypeError:
            return self._factory(argv, self._on_output, self._on_exit)

    def _emit_ipsec_initiate_failed(self) -> None:
        with self._lock:
            if self._ipsec_start_error_emitted:
                return
            self._ipsec_start_error_emitted = True
            logs = list(self._ipsec_startup_logs)
        hint = classify_ipsec_initiate_logs(logs)
        code, message = initiate_failure_report(hint)
        self._emit(HelperEvent(kind=HelperEventKind.ERROR, code=code, message=message))

    def _emit_ipsec_daemon_start_failed(self, message: str) -> None:
        with self._lock:
            if self._ipsec_start_error_emitted:
                return
            self._ipsec_start_error_emitted = True
        self._emit(
            HelperEvent(
                kind=HelperEventKind.ERROR,
                code="IPSEC_DAEMON_START_FAILED",
                message=message,
            )
        )

    def _emit(self, event: HelperEvent) -> None:
        listener = self._listener
        if listener is not None:
            listener(event)


def _default_selector(require_saml: bool) -> OpenfortivpnCapabilities | None:
    return resolve_approved_executable(require_saml=require_saml)


def default_swanctl_runner(
    argv: list[str],
    timeout: float,
    env: dict[str, str] | None = None,
) -> SwanctlCommandResult:
    """Run allowlisted swanctl with a list argv. Never uses a shell.

    Requires STRONGSWAN_CONF so swanctl cannot fall back to the system VICI
    socket at unix:///var/run/charon.vici.
    """
    if env is None or not env.get(STRONGSWAN_CONF_ENV):
        return SwanctlCommandResult(
            returncode=78,
            stderr="Refusing to run swanctl without a private STRONGSWAN_CONF.",
        )
    try:
        completed = subprocess.run(  # noqa: S603 — list argv, shell=False
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
            env=env,
        )
    except FileNotFoundError:
        return SwanctlCommandResult(returncode=127, stderr="swanctl executable was not found.")
    except subprocess.TimeoutExpired:
        return SwanctlCommandResult(returncode=124, stderr="swanctl timed out.")
    return SwanctlCommandResult(
        completed.returncode,
        completed.stdout or "",
        completed.stderr or "",
    )


def _is_swanctl_usage_line(line: str) -> bool:
    """Return True for swanctl usage-banner lines that flood the GUI log."""
    stripped = line.strip()
    if not stripped:
        return False
    lowered = stripped.lower()
    if lowered == "usage:" or lowered.startswith("usage:"):
        return True
    if stripped.startswith("swanctl --"):
        return True
    if stripped.startswith("--") and " (-" in stripped:
        return True
    if lowered.startswith("strongswan ") and "swanctl" in lowered:
        return True
    return lowered.startswith("loaded plugins:")


def _is_swanctl_cli_parse_line(line: str) -> bool:
    """Return True for a swanctl getopt/operation rejection line."""
    lowered = line.lower()
    if "unrecognized option" in lowered:
        return True
    if "invalid operation" in lowered:
        return True
    return "invalid --" in lowered and "option" in lowered


def wait_for_unix_socket(path: Path, timeout: float) -> bool:
    """Return True when *path* exists before *timeout* seconds elapse."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(CHARON_READY_POLL_SECONDS)
    return False


def wait_for_charon_ready(
    path: Path,
    timeout: float,
    *,
    poll_exit: Callable[[], int | None],
    socket_wait: ViciWait,
    cancelled: Callable[[], bool] | None = None,
) -> str:
    """Wait for the private VICI socket, or return as soon as charon exits.

    Returns ``ready``, ``exited``, ``cancelled``, or ``timeout``.
    """
    deadline = time.monotonic() + timeout
    while True:
        if cancelled is not None and cancelled():
            return "cancelled"
        if poll_exit() is not None:
            return "exited"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        slice_timeout = min(CHARON_READY_POLL_SECONDS, remaining)
        if socket_wait(path, slice_timeout):
            if poll_exit() is not None:
                return "exited"
            return "ready"
    if cancelled is not None and cancelled():
        return "cancelled"
    if poll_exit() is not None:
        return "exited"
    return "timeout"


def _charon_exit_message(code: int, logs: list[str]) -> str:
    """Describe an early charon exit using already-redacted startup output."""
    message = f"The IPsec daemon exited before opening its control socket (status {code})."
    detail = ""
    for line in reversed(logs):
        text = line.strip()
        if not text:
            continue
        if text.lower().startswith("usage:"):
            continue
        detail = text
        break
    if detail:
        return f"{message} Last output: {detail}"
    return message
