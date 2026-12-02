# Gold Debian 13 ARM64 Native VZ Engine (`feat/debian-vz-engine`)

Zero-Tart, Apple-native `Virtualization.framework` Linux VM engine built alongside Gold VM Manager's existing macOS Tart runtime.

## Architecture Summary

- **Zero Tart / Zero FSL-1.1 dependency on Debian path**: Boots official Debian 13 (Trixie) ARM64 genericcloud disks directly with `VZEFIBootLoader` via `GoldDebianVM.swift` (`com.apple.security.virtualization` entitlement).
- **Drop-in `PacketPolicy` + `gvproxy` network isolation**:
  - `packet_policy.PacketPolicy` adds a 100% backwards-compatible optional `management_ports: Iterable[int] = (22,)` parameter.
  - `debian_launcher.py` runs `PacketPolicy(mac, endpoints, allow_management=True, management_ports=(5901,))`, permitting ONLY:
    1. DHCP/ARP on `192.168.127.0/24`
    2. Gateway-initiated loopback VNC (`127.0.0.1:<vnc_port> -> 192.168.127.2:5901`)
    3. Guest outbound traffic to the pinned public IPv4 VPN endpoints from `vpn_store.py` / `vpn_config.py`
  - Blocks 100% of direct internet egress, DNS port 53 leaks, and host loopback proxy (`192.168.127.254:7897`) access.
  - Without a bound VPN policy, `offline` sandbox mode drops 100% of external internet egress (never silently borrows host proxies).
- **Per-VM Independent Mihomo Core**:
  - Pins official `MetaCubeX/mihomo` Linux ARM64 `v1.19.34` (exact size `20684679` bytes, SHA-256 `daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f`).
  - Stages `mihomo` + normalized `config.yaml` (`MATCH,PROXY`, tunneled DNS, `route-exclude-address: ['192.168.127.0/24']` so VNC coexists with strict TUN) read-only via VirtioFS `gvm-vpn`.
- **Full Desktop & Claude Stack**:
  - Official Anthropic ARM64 Debian APT `claude-desktop` (verified against GPG fingerprint `31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`) + `claude` CLI + Chromium + `tint2` taskbar + Openbox right-click menu + `lxterminal` + Noto CJK fonts.
- **Complete Isolation from Existing macOS Tart VMs**:
  - Private storage lives exclusively under `~/Library/Application Support/GoldVMManager/debian/` and `debian-registry.json`.
  - Existing `~/.tart/vms`, `registry.json`, `lifecycle.py`, `oneclick.py`, and all macOS Tart endpoints are untouched.

## Files Added / Modified (Merge Handoff for Claude Code)

### New Files
- `GoldDebianVM.swift`: Native Swift `VZEFIBootLoader` runner with per-VM `VZGenericMachineIdentifier`, VirtioFS shares, `VZFileHandleNetworkDeviceAttachment`, and graceful ACPI shutdown (`SIGUSR2`/`SIGTERM`).
- `debian_artifacts.py`: Pinned Debian 13 + Mihomo Linux ARM64 artifacts, `GoldDebianVM.swift` build/signing receipt, `gvproxy` locator, APFS CoW golden template importer.
- `debian_registry.py`: Private `0o700`/`0o600` Debian VM registry, unique MAC & VNC loopback port (`5910..5999`) allocator, `vpn_store.claim_configuration()` binding, `runtime_shares.validate_shares()` integration.
- `debian_launcher.py`: Per-VM launcher wiring `gvproxy` + `PacketPolicy` + `GoldDebianVM` + per-boot `cloud-init` seed ISO + Mihomo + VNC/Openbox/tint2/Claude Desktop.
- `debian_engine.py`: Thread-safe `DebianController` facade used by `manager.py`.
- `debian_builder.py`: Reproducible CLI builder for the Debian 13 + Claude Desktop golden template.
- `static/debian.js`, `static/debian.css`: CSP-strict (`script-src 'self'`, in-app `<dialog>` modals, zero `innerHTML`) Debian engine UI panel including live `<progress>` golden build banner, one-click from-scratch golden build modal, and full VirtioFS shared-folder management modal with explicit write-risk acknowledgement.
- `tests/test_debian_engine.py`: Isolated unit, security, package-closure, golden-build dispatch/interruption, shares round-trip, and HTTP API tests.

### Minimally Modified Existing Files
- `packet_policy.py`: +6/-1 lines (optional `management_ports=(22,)` parameter, default identical to prior behavior).
- `manager.py`: +56/-2 lines (registers `self.debian` controller and `/api/debian/*` routes including `/api/debian/golden/build`, plus `/debian.js` and `/debian.css`).
- `install_app.py`: +4/-3 lines (adds new Python/static/Swift files to package closure).
- `static/index.html`: +7/-0 lines (loads `/debian.css`, `/debian.js`, and adds `<section id="debian-section">`).
- `API_CONTRACT.md`: Appends `/api/debian/*` contract documentation.

## Verification Evidence

- `python3 -B -m unittest discover -s tests -p test_debian_engine.py -v`: **9/9 OK**
- `python3 -B -m unittest discover -s tests -p test_protected_launcher.py`: **6/6 OK**
- `python3 -B -m unittest discover -s tests -p "test_vpn*.py"`: **82/82 OK**
- `node --check static/debian.js`: **OK**
- Live Web UI Browser QA (`1440x900` against real `manager.AppServer` on `127.0.0.1:18799`):
  - **0 console errors**, **0 CSP violations** (`50/50` HTTP 200), **0 horizontal overflow**
  - Verified readiness bar, live 75% `<progress>` golden build banner, VM card with share chip, `<dialog>` shared-folder modal (including `改为读写` write-risk warning & checkbox), and `<dialog>` create-VM modal.
- Live Apple Silicon hardware E2E (`GoldDebianVM.swift` + `mihomo v1.19.34` + `gvproxy` + `PacketPolicy` + VirtioFS + `debian_launcher.py --network-mode protected`):
  - Helper compile & sign: `1.31s`
  - Golden template APFS import: `8.2 ms`
  - New VM APFS clone: `12.1 ms`
  - VZ boot: `113 ms`; in-guest `Mihomo Meta v1.19.34` (`with_gvisor`) initialized in `0ms`, `Meta` TUN interface `UP`, listening on `127.0.0.1:7890`
  - Coexistence verified: host loopback VNC `RFB 003.008` stays reachable through `PacketPolicy` **after** Mihomo strict TUN is up (`route-exclude-address: ['192.168.127.0/24']`)
  - Leak checks inside guest: `HOST_PROXY=BLOCKED` (`192.168.127.254:7897`), `DIRECT_INET=BLOCKED` (`1.1.1.1`), VirtioFS `/mnt/shared/diag` verified, clean ACPI shutdown (`rc=0`).

## Notes for Claude Code Before Merging to `main`

1. Branch `feat/debian-vz-engine` was branched cleanly from `9a5068e` (the latest healthy commit before `dcba937` accidentally overwrote `static/index.html` with a Cloudflare landing page). When merging into `origin/main`, ensure `dcba937`'s overwrite of `static/index.html` is reverted or resolved in favor of `Gold · 本地虚拟机工作空间`.
2. This branch was developed in an isolated git worktree so the owner's uncommitted files in the main checkout were not modified.
3. Nothing has been pushed to `origin`.
