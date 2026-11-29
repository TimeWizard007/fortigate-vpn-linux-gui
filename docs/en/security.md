# Security model

This document summarises the security model. Operational reporting instructions
live in [`SECURITY.md`](../../SECURITY.md) at the repository root.

**This project is not affiliated with, endorsed by, or sponsored by Fortinet.**

## Process split

| Process | Privilege | Role |
| ------- | --------- | ---- |
| GUI | Unprivileged user | Display UI, collect intent, open the system browser |
| VpnBackend | Same unprivileged user | Structured helper requests, SAML URL handling, redacted logs |
| Privileged helper | Root via polkit | Start/stop the selected VPN backend only |
| openfortivpn | Helper-owned | SSL VPN tunnel and SAML callback listener |
| strongSwan charon | Helper-owned, distro packages | IPsec IKE/ESP; not bundled |
| System browser | Unprivileged user | Microsoft Entra ID / FortiGate SAML pages |

The GUI must never run as root. It refuses to start as UID 0. Extra rights for
PPP, routes, and DNS belong in the helper, not in the Qt process. Running the
whole desktop app as root would enlarge the attack surface (UI, clipboard,
file dialogs, plugins).

polkit action: `com.fortigate-vpn-linux-gui.manage-vpn`. Packaged defaults
are `allow_any=no`, `allow_inactive=no`, and `allow_active=yes`. An **active
local** desktop user can start the helper through `pkexec` without an
administrator password. Inactive sessions and non-local callers are denied.
The helper still performs privileged networking (tunnels, routes, DNS); this
is not an unprivileged VPN path. All active local users on the workstation
receive this authorization. Package installation and upgrades still require
administrator privileges. The GUI is not launched with pkexec. There are no
sudoers rules, no polkit JavaScript `.rules` file, and openfortivpn is not
setuid.

## Command construction

Non-SSO:

```text
openfortivpn <gateway>:<port>
```

SSO:

```text
openfortivpn <gateway>:<port> --saml-login
```

Pinned certificate:

```text
openfortivpn <gateway>:<port> [--saml-login] --trusted-cert <sha256>
```

Opt-in SSL Split DNS:

```text
openfortivpn <gateway>:<port> [--saml-login] [--trusted-cert <sha256>] --set-dns=0 --pppd-use-peerdns=0
```

Only those allowlisted DNS flags are accepted. `--set-dns=1` and
`--pppd-use-peerdns=1` are rejected.

Arguments are a **list** with `shell=False`. No password, cookie, or token is
passed on the command line. `--trusted-cert` is added only with a helper-
validated SHA-256 digest as a separate argv item. The helper never accepts a
raw command string or an arbitrary executable path.

Gateway, port, fingerprint, and operation are validated in the GUI **and**
again inside the helper.

## Browser and URLs

Subprocess output is untrusted. Before opening a URL the backend:

- parses it with `urllib.parse`
- requires `http` or `https`
- rejects `javascript:`, `file:`, `data:`, loopback callback URLs, and
  whitespace/shell fragments
- never passes the URL through a shell

The helper emits a validated SAML URL event. The unprivileged GUI opens the
browser. The helper/openfortivpn keep the localhost callback.

The GUI does not display the full sign-in URL. Copy uses origin+path only
because query strings can carry session identifiers.

## Secrets

- VPN passwords and IPsec pre-shared keys are not stored in `profiles.json`.
- An IPsec pre-shared key may be saved, only when the user opts in, through
  the Linux desktop Secret Service / GNOME Keyring (`keyring`). It is keyed
  by the stable profile id. There is no custom encryption and no plaintext
  fallback. If Secret Service is unavailable, the PSK is entered at connect
  time.
-   The XAuth username may be stored in the profile as a non-secret reminder.
  The XAuth password may be saved in Secret Service only when the user opts
  in. It is never stored in `profiles.json`.
- SAML tokens, SVPNCOOKIE, session ids, PSKs, and XAuth passwords must never
  be written to logs, profile files, diagnostics, or exceptions.
- Every backend log line passes through `redact_log_line` (case-insensitive)
  before it is shown.
- Copied and exported diagnostic reports are sanitized the same way. They must not include
  passwords, tokens, cookies, SAML payloads, PSK, tokenid, FCT UID, or helper request bodies.
- Profile **Export** never includes secrets. Profile **Import** rejects credential-bearing files.
- Encrypted **Backup** (`.fvbackup`) may include saved IPsec PSK and XAuth
  password only inside Argon2id + AES-256-GCM. SSL passwords, SAML cookies,
  tokens, tokenid, and FCT UID are never backed up. See
  [`backup.md`](backup.md).
- Opening Diagnostics does not launch pkexec and does not request interactive
  authorization.
- Connection profile files contain **no authentication secrets**.
  `trusted_cert_sha256` is a public certificate pin, not a password.
- Application IPsec credentials are loaded only into the private charon
  through `/run/charon.fvl.vici`. They must never be sent to the system
  VICI socket `/run/charon.vici`. Leftover recovery never kills an unrelated
  charon or deletes `/run/charon.pid`.

## Trust

Certificate verification is never silently disabled. An unknown FortiGate
certificate requires an explicit **Trust this certificate for this VPN
profile** action (pinning). Cancel does not save a pin and does not retry.

If a pin exists and openfortivpn presents a **different** fingerprint, the UI
warns that the gateway certificate has changed. The previous pin is never
replaced automatically.

## What this release does not do

- No sudo or sudoers integration.
- No arbitrary root command execution through the helper.
- No automatic package installation from the GUI. Ubuntu 24.04 uses the
  `fortigate-vpn-linux-gui` `.deb` or `apt` from the project repository.
  About reports GitHub Releases availability and local Debian/APT install
  context. The GUI never runs `apt`, `sudo`, or `pkexec` to upgrade itself.
  Copyable upgrade commands are for the user to run in a terminal.
- Update checks use HTTPS to the public GitHub Releases API. They do not send
  tokens, profiles, gateways, or telemetry. Failure is not treated as an
  available update.
- APT clients trust a dedicated keyring with `signed-by=`. `apt-key add` is
  not used. The repository signing private key is not in git.
- No direct firewall, route, or DNS changes by the GUI. The helper may apply
  a temporary systemd-resolved overlay for IPsec and for opt-in SSL Split DNS;
  it never edits `/etc/resolv.conf`. Split DNS is fail-closed: overlay failure
  disconnects the tunnel instead of leaking queries to the LAN resolver.
  DNS servers that are not routed via the VPN interface are not installed on
  the PPP link. The GUI sends the additive `dns` object only when the helper
  advertises `ssl_resolved_dns`.
- No secrets in `profiles.json`. Optional IPsec PSK/XAuth storage uses Secret
  Service only; there is no plaintext fallback.
- Logs are in memory only; they are not persisted to disk.
- No embedded webview.
- No auto-trust and no TLS validation disable.
- Auto-reconnect never bypasses SAML or certificate validation.
- Autostart is user-level only (`~/.config/autostart/`); no system-wide
  autostart and no automatic VPN connect at login.
- The package does not stop, disable, or reconfigure an unrelated system
  strongSwan installation. Application IPsec uses a private VICI socket and
  fails if UDP/500 or UDP/4500 is already owned.
