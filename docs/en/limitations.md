# Known limitations

v1.6.2 is a CI/CD maintenance release on the frozen v1.4.0 / v1.3.0 SSL and
IPsec backends (tray, optional autostart, and optional auto-reconnect
unchanged). It publishes the tagged v1.6.1 Split DNS feature set after
GitHub Actions was pinned to Ubuntu 24.04. SSL Split DNS is opt-in per
profile; existing profiles keep OpenFortiVPN Legacy DNS until enabled. The
GUI does not self-update. Encrypted Backup covers profiles and saved IPsec
secrets only; SSL passwords and SAML sessions are not persisted.

- The GUI never runs as root. Privileged work goes through the helper only.
- The helper and polkit policy must be installed for a real tunnel. Missing
  helper, missing polkit, authorization denied, and version mismatch are
  reported; the GUI does not fall back to sudo or to spawning openfortivpn
  as the desktop user.
- Ubuntu 24.04 packaged openfortivpn **1.21.0** (`/usr/bin/openfortivpn`)
  lacks `--saml-login`. The FortiGate VPN Linux GUI `.deb` ships a
  package-owned **1.24.1** at `/usr/libexec/fortigate-vpn-linux-gui/openfortivpn`.
- Certificates are never auto-trusted. TLS validation is never disabled.
  `--trusted-cert` is added only after an explicit per-profile pin.
- A changed gateway certificate is not accepted automatically.
- Auto-reconnect is **off by default**. It runs only after unexpected tunnel
  loss, never after Disconnect or Quit, never after certificate rejection,
  and never without SAML/browser or explicit certificate trust when those
  are required. Rapid authentication failures are not retried in a loop.
- Autostart only launches the GUI after login. It does not connect the VPN.
  The `.desktop` file is user-level (`~/.config/autostart/`) and does not
  require root.
- Close-to-tray needs a working system tray. Without a tray, closing the
  window still exits the application.
- Only one connection attempt runs at a time. Rapid extra Connect clicks are
  ignored. Certificate trust retries once after the previous process exits.
- Disconnect/Cancel is safe during STARTING, WAITING_FOR_AUTH,
  WAITING_FOR_CERTIFICATE_TRUST, CONNECTING, and CONNECTED. The browser is
  not force-closed; the SAML listener goes away with the process.
- IPsec is a generic profile type. This release starts IKEv1 Aggressive Mode
  with PSK, XAuth, Mode Config, NAT-T, and FortiGate/Cisco Unity split include,
  and IKEv2 + SAML/SSO with FortiClient-compatible EAP-MSCHAPv2 and negotiated
  `INTERNAL_IP4_SUBNET` split-tunnel. Main Mode, certificate authentication,
  and manual-address IPsec are not connected.
- IPsec uses distribution strongSwan (`charon`/`swanctl`). It is not bundled.
  Ubuntu 24.04 packages it. Debian 13, Fedora, Windows, and macOS are not
  claimed.
- Application-owned IPsec cannot share UDP/500 and UDP/4500 with another IKE
  daemon (including `strongswan-starter`). The client detects that conflict
  and fails cleanly with **IKE ports in use**; it does not stop, disable, or
  kill the unrelated service. SSL VPN can still connect while system
  strongSwan is running. The `.deb` never stops `strongswan-starter`. Two
  IKE daemons cannot both own the same UDP ports.
- Pre-shared keys are not stored in `profiles.json`. When the user opts in,
  the IPsec PSK and/or XAuth password may be saved in the desktop Secret
  Service / GNOME Keyring, keyed by profile id, in separate Secret Service
  names. If Secret Service is unavailable, each secret is entered at connect
  time. There is no plaintext fallback. `username_hint` is not a secret.
- The GUI does not modify firewall rules, routes, or DNS itself. The helper
  may apply a temporary systemd-resolved overlay for IPsec and for opt-in
  SSL Split DNS; it does not edit `/etc/resolv.conf`. Split DNS requires
  systemd-resolved. FortiGate DNS servers that are not routed via the VPN
  interface (including a public resolver such as 8.8.8.8) are skipped; if
  none remain, the tunnel is disconnected instead of leaking queries. An
  installed **1.6.0** helper lacks `ssl_resolved_dns`; Split DNS profiles
  fail closed at connect until the helper is updated, while Legacy profiles
  keep working.
- Split DNS troubleshooting: `/etc/resolv.conf` must remain the systemd-resolved
  stub (`127.0.0.53`). If Split DNS connect fails, the helper disconnects
  rather than leaving a half-applied overlay; check helper capability
  `ssl_resolved_dns`, that systemd-resolved is the stub resolver, and that at
  least one FortiGate DNS address is routed via the PPP interface. Unchecking
  Split DNS returns the profile to Legacy DNS without changing IPsec profiles.
- Packages are never installed automatically by the GUI. Ubuntu 24.04
  installation uses the `fortigate-vpn-linux-gui` `.deb` or `apt` from the
  project repository. Update checks report GitHub Releases and local package
  context. The GUI never runs `apt`, `sudo`, or `pkexec` to upgrade itself.
- Logs are in-memory only and are redacted. They are not written to disk.
- Copied and exported diagnostic reports are sanitized and must not contain
  secrets. Inspect an export before attaching it to a GitHub issue.
- The full SAML URL is not shown; copy uses origin+path only.
- Profiles are local per-user JSON. They are not synced. Encrypted Backup
  (`.fvbackup`) can copy profiles and saved IPsec secrets; SSL passwords and
  SAML sessions are never persisted or backed up. Restore needs Secret
  Service when the backup contains IPsec secrets.
- Linux only; Ubuntu 24.04 LTS amd64 is the supported release platform.
- Documentation exists in English and Polish; other languages are not provided.
- If `libxcb-cursor.so.0` is missing, startup shows a dialog with
  `sudo apt install libxcb-cursor0` and exits.
- If `openfortivpn` or the helper is missing, the GUI still starts.

This project is independent software. It is not FortiClient, and it is not
affiliated with, endorsed by, or sponsored by Fortinet. Fortinet, FortiGate,
and FortiClient are trademarks of their respective owner(s).
