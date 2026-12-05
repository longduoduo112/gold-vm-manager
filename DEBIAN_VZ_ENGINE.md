# Gold Debian 13 ARM64 Native VZ Engine (`feat/debian-vz-engine`)

Zero-Tart, Apple-native `Virtualization.framework` Linux VM engine built alongside Gold VM Manager's existing macOS Tart runtime.

## Architecture Summary

- **Zero Tart / Zero macOS regression**:
  - `packet_policy.py` is **100% untouched** (`PACKET_SHA256` preserved for all existing macOS preinstalled VMs; `test_preinstall_runtime.py` 62/62 green).
  - Debian-specific Ethernet filtering lives in `debian_policy.py` (`DebianPacketPolicy`), permitting ONLY DHCP/ARP, gateway-initiated loopback VNC (`:5901`), and (in `protected` mode) pinned public IPv4 VPN endpoints. `offline=True` constructs with zero external endpoints.
- **Verified Red Hat `gvproxy` & Pinned Artifacts**:
  - `debian_artifacts.ensure_debian_gvproxy()` reuses `host_tools.verify_gvproxy()` (exact `GVPROXY_SHA256`, Red Hat Developer ID `codesign`, `spctl` notarization) and `host_tools.ensure_gvproxy()`.
  - Staged local archives are copied into private `0600` temp files before SHA-256 verification; downloads use an HTTPS allowlist redirect handler (`_PinnedHTTPSRedirectHandler`).
  - Golden templates publish into immutable generational directories (`STATE_DIR/debian/golden/releases/<gen_id>/`) and atomically flip `golden/current.json` under `state_lock`; `debian_builder.py` uses canonical `STATE_DIR/debian/tmp` (never symlinked `/tmp`) and requires clean guest exit (`returncode == 0`) plus post-sync `BUILD_OK`.
- **Lifecycle, Lock & Secret Hygiene**:
  - `debian_launcher.py` acquires `vdir/run.lock` immediately, writes pre-spawn `starting` reservations, never auto-kills on graceful `SIGUSR2` ACPI shutdown, and reports non-zero VZ exits as `failed`. During the brief pre-spawn reservation window (before `launcher_pid` is recorded), `force-stop` is guarded to avoid spurious errors.
  - **Guest reboot == shutdown (L-18)**: Under Apple `Virtualization.framework` (`GoldDebianVM.swift`), guest-initiated `reboot` exits `VZVirtualMachine` cleanly without automatically rebooting the VM; from the manager's perspective guest reboot behaves identically to shutdown (`state` returns to `stopped` and requires an explicit user start).
  - `delete_vm` and `bind_vpn` require verified `stopped` state and exclusive `run.lock`; corrupt/unreadable `status.json` locks the VM as `unknown`, while a dead launcher with surviving `GoldDebianVM` / `gvproxy` residual processes or held `run.lock` surfaces as `orphaned`, allowing explicit secondary-confirmed recovery via `POST /api/debian/vms/<name>/action` (`{"action":"recover"}`) to terminate residual processes and release stale locks.
  - Active golden builds (`golden_build.active == true`, reporting `{version, job_id, pid, phase, progress, message, started_at, updated_at, active, error}`) can be cancelled via `POST /api/debian/golden/cancel` without impacting existing VMs or previously published golden generations. `POST /api/debian/golden/prepare` with `mode:"ensure-tools"` supports `download_mihomo`, `download_gvproxy`, `staged_mihomo_gz`, and optional `proxy_port` (`1024..65535`).
  - VNC secrets are never embedded in `0755` scripts, `golduser` login passwords, or `/usr/bin/open` argv: guest receives credentials via a private `0700`/`0600` read-only `gvm-vnc` VirtioFS share immediately unmounted after `vncpasswd -f`. `open-vnc` verifies `gvproxy_pid` listening on `127.0.0.1:<port>` and `vnc_ready`, prefers TigerVNC (`TigerVNC.app` in `/Applications` or `~/Applications`), and delivers the DES-obfuscated password over an anonymous stdin pipe (`/dev/stdin`, never disk/clipboard/argv); `copy-vnc-password` copies via `/usr/bin/pbcopy` stdin, and `reveal-vnc-password` returns the password only on explicit user reveal click.
  - VPN Mihomo config + pinned endpoints commit atomically in `vpn-bundle.json`; registry enforces 64-VM cap pre-write; dead/moved host shares remain visible and removable in UI; `bootstrap.py` checks `capabilities.debian_vz` on upgrade handshakes.

## Files Added / Modified

### New Files
- `GoldDebianVM.swift`: Native Swift `VZEFIBootLoader` runner (`SIGUSR2` pure ACPI shutdown, `SIGTERM`/`SIGINT` explicit force stop).
- `debian_policy.py`: `DebianPacketPolicy` (protected + first-class zero-egress offline mode) leaving `packet_policy.py` untouched.
- `debian_artifacts.py`: Verified `gvproxy` staging, HTTPS-allowlisted downloads, copy-then-hash staged verification, generational golden template publishing.
- `debian_registry.py`: Private `0700`/`0600` registry (pre-write 64-VM cap), atomic `vpn-bundle.json`, `run.lock` guards, lenient UI dead-share reporting.
- `debian_launcher.py`: Per-VM protected launcher with `gvm-vnc` + `gvm-vpn` private VirtioFS injection, `DebianPacketPolicy`, and no-auto-kill `SIGUSR2`.
- `debian_engine.py`: Thread-safe `DebianController` facade with fail-closed `unknown` detection, pre-spawn reservations, and `copy-vnc-password`.
- `debian_builder.py`: Canonical-tmpdir golden builder (`tigervnc-tools`, single primary Anthropic GPG fingerprint check, clean VZ exit code `0` gate).
- `static/debian.js`, `static/debian.css`: CSP-strict UI with `<dialog>` modals, live `<progress>` build banner, `allow_resolve` + normalization warning confirmation, dead-share removal, and distinct runtime vs configured mode badges.
- `tests/test_debian_engine.py`: 15 isolated unit, security, P0/P1 regression, package-closure, and HTTP API tests.

### Minimally Modified Existing Files
- `packet_policy.py`: **0 lines changed (byte-for-byte identical to `9a5068e`)**.
- `manager.py`: Registers `self.debian` controller and `/api/debian/*` routes + `/debian.js`, `/debian.css`.
- `bootstrap.py`: Adds `required_debian=True` capability check in `main()` handshake (default `False` for existing callers).
- `install_app.py`: Adds new Python/static/Swift files to `source_snapshot()` closure.
- `static/index.html`: Loads `/debian.css`, `/debian.js` and adds `<section id="debian-section">`.
- `API_CONTRACT.md`: Documents `/api/debian/*` routes and semantics.

## Verification Evidence

- `python3 -B -m unittest discover -s tests -p test_debian_engine.py -v`: **15/15 OK**
- `python3 -B -m unittest discover -s tests -p test_preinstall_runtime.py`: **62/62 OK** (macOS `PACKET_SHA256` compatibility verified)
- `python3 -B -m unittest discover -s tests -p test_protected_launcher.py`: **6/6 OK**
- `python3 -B -m unittest discover -s tests -p "test_vpn*.py"`: **82/82 OK**
- `node --check static/debian.js`: **OK**
- Live Apple Silicon hardware E2E (post-P0 fixes):
  - Red Hat `gvproxy` verified via `host_tools.verify_gvproxy()`: `2.42s`
  - `GoldDebianVM.swift` compiled & signed: `1.51s`
  - Generational golden publish + APFS clone + protected boot + `gvm-vnc` secret injection + `Mihomo v1.19.34` TUN (`Meta UP`, `HOST_PROXY=BLOCKED`, `DIRECT_INET=BLOCKED`) + VNC `RFB 003.008` + pure ACPI `SIGUSR2` shutdown (`exit_code=0`, `rc=0`): `13.84s`.
