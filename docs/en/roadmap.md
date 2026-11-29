# Roadmap

Dates are not committed. Order may change as design work proceeds.

## v0.1.x — foundation

- Python package and `python -m fortigate_vpn_gui` entry point
- Placeholder PySide6 GUI (no VPN operations)
- Startup runtime dependency check
- English and Polish documentation, pytest, Ruff, and GitHub Actions CI

## v0.2.x — profiles

- Persistent FortiGate connection profiles
- XDG JSON storage without secrets
- Profiles page Add / Edit / Delete
- Connection page selector integration

## v0.3.x — openfortivpn backend

- Unprivileged `openfortivpn` process lifecycle
- Connection states and Connect / Disconnect wiring
- Runtime detection of `openfortivpn`
- In-memory Logs page with redaction

## v0.4.x — SAML/SSO

- Native `openfortivpn --saml-login`
- System-browser Microsoft Entra ID / FortiGate SAML
- SAML-capable binary discovery (PATH, `/usr/local/bin`, `/usr/bin`)
- `WAITING_FOR_AUTH`, Cancel, 120s timeout
- Expanded redaction and SAML diagnostics

## v0.5.x — privileged helper

- polkit helper for connect / disconnect / status
- Controlled privileged openfortivpn execution
- Explicit per-profile SHA-256 certificate pinning
- Certificate-change warning
- Helper diagnostics

## v0.6.x — connection reliability

- Explicit `WAITING_FOR_CERTIFICATE_TRUST` wait
- One active connection attempt; retry waits for cleanup
- Certificate event/dialog deduplication
- Unexpected tunnel-loss detection (no auto-reconnect in 0.6.x)
- Safer Disconnect/Cancel during all active phases
- Clearer lifecycle diagnostics and user-facing logs

## v0.9.0 — Diagnostics

- Expanded diagnostics for helper, DNS, routing, and VPN interface
- Diagnostic report export (sanitized, copyable)

## v1.1.0 — IPsec remote access

- Generic FortiGate IPsec remote-access profiles
- Distro strongSwan backend (not bundled)
- Live-tested: IKEv1 Aggressive + PSK + XAuth + Mode Config + NAT-T + Unity split include
- Optional Secret Service storage for PSK and XAuth password
- Helper protocol 0.8.0; Debian package 1.1.0-1
- Supported platform remains Ubuntu 24.04 LTS amd64 only

## v1.2.0 — hardening, diagnostics, UX

- Conservative Connection-page failure classification
- Copy diagnostics and Export diagnostics (sanitized text/ZIP)
- IPsec leftover detection and owned-state recovery on the next connect
- Application IPsec isolated from system strongSwan (private VICI; IKE port
  conflict fails with **IKE ports in use**; no automatic stop of
  `strongswan-starter`)
- Profile/credential UX (VPN type, stored securely / not stored / unavailable)
- Application 1.2.0; helper protocol remains 0.8.0; Debian package 1.2.0-1

## v1.3.0 — IKEv2 + IPsec SAML/SSO

- FortiGate IKEv2 + external-browser SAML/SSO
- FortiClient-compatible EAP-MSCHAPv2
- Private strongSwan/charon isolation and FortiClient compatibility plugin
- Negotiated split-tunnel (`INTERNAL_IP4_SUBNET`) and split DNS
- Safe Connect → Disconnect → Connect with explicit gateway `/32` preservation
- Application 1.3.0; helper capability version 0.9.0; `protocol_version` 1; Debian package 1.3.0-1
- Existing SSL/SAML and IKEv1 PSK+XAuth remain supported
- Research history: [docs/research/ipsec-saml-sso.md](../research/ipsec-saml-sso.md)

## v1.4.0 — GUI profile management

- Profile families in the GUI: SSL VPN, IPsec IKEv1, IPsec IKEv2 SAML/SSO
- New / Edit / Duplicate / Delete / Import / Export
- Secret-free versioned profile export; import never accepts plaintext credentials
- Connection-page family summary; diagnostics Copy diagnostic report
- Frozen v1.3.0 VPN protocol backend (no protocol research in this release)
- Application 1.4.0; helper capability version remains 0.9.0; `protocol_version` 1; Debian package 1.4.0-1
- Live-validated: SSL VPN SAML/SSO; IKEv1 PSK + XAuth including Edit/Save reconnect; IKEv2 SAML/SSO

## v1.5.0 — distribution and updates

- GitHub Releases update check and About component versions
- GitHub Actions tag workflow builds and attaches the Debian package
- Static APT repository path (signed-by keyring; not self-update)
- Application 1.5.0; helper capability version remains 0.9.0; `protocol_version` 1; Debian package 1.5.0-1
- Frozen v1.4.0 / v1.3.0 VPN protocol backend (no protocol research in this release)

## v1.6.0 — feature complete / maintenance mode

- Encrypted Backup/Restore (`.fvbackup`; Argon2id + AES-256-GCM)
- Export remains secret-free; Backup is the secrets-capable copy
- APT-aware About/update status (read-only; the GUI never runs apt/sudo/pkexec to update itself)
- One tray notification per newly observed GitHub release
- Desktop Keywords; `profiles.json` writes mode 0600
- Application 1.6.0; helper capability version remains 0.9.0; `protocol_version` 1; Debian package 1.6.0-1
- Frozen v1.4.0 / v1.3.0 VPN protocol backend (no protocol research in this release)

## v1.6.1 — SSL Split DNS (production blocker)

- Opt-in SSL VPN Split DNS via systemd-resolved; existing profiles stay on Legacy DNS
- Helper capability `ssl_resolved_dns`; `protocol_version` remains 1; helper 0.9.0
- Application 1.6.1; Debian package 1.6.1-1
- IPsec DNS and routing unchanged
- Tagged; GitHub Release package was not published (`ubuntu-latest` → Ubuntu 26.04)

## v1.6.2 — CI/CD Ubuntu 24.04 pin

- Pin GitHub Actions CI, Release, and APT publish to `ubuntu-24.04`
- Publishes the frozen v1.6.1 Split DNS feature set as Debian 1.6.2-1
- Application 1.6.2; helper 0.9.0; `protocol_version` 1
- No VPN protocol changes versus tagged v1.6.1

## Later (maintenance; not claimed as new features)

- IKEv1 Main Mode, certificate authentication, manual-address IPsec
- Debian 13, Fedora, Windows, macOS

## v1.0.0 — packaging and stable release

- Debian/Ubuntu `.deb` for Ubuntu 24.04 LTS amd64
- Desktop launcher, icon, packaged helper and polkit policy
- Application version 1.0.0; helper protocol remains 0.7.0

## v0.8.0 — Profiles UX

- First-class Profiles management for many FortiGate gateways
- Connect from the profile list using the existing VPN controller
- Duplicate, default profile, empty state, field-level validation
- Unique profile names (case-insensitive); v0.7.1 config remains loadable

## v0.7.1 — UI/UX polish

- Connection-page copy and button hierarchy
- About-page helper/SAML explanation
- reconnect log noise reduction
- failed-state on-page hint

## v0.7.0 — desktop UX

- Tray integration
- Desktop UX (close-to-tray, shutdown “Closing...” feedback)
- Optional automatic reconnect after unexpected tunnel loss
- Manual reconnect
- Optional user-level autostart
- About / project / license information
- Graceful shutdown UI

The GUI must never run as root.
