"""Private registry and lifecycle storage for native Debian 13 ARM64 VMs.

Completely separate from Tart's ~/.tart/vms and registry.json so existing
macOS VMs are never touched or collided with. No import side effects.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import uuid

import debian_artifacts as artifacts
import managed_registry as registry
import runtime_shares as shares_lib
import vpn_store


REGISTRY_FILENAME = 'debian-registry.json'
VNC_PORT_MIN = 5910
VNC_PORT_MAX = 5999
CPU_MIN, CPU_MAX_FALLBACK = 2, 16
MEM_GIB_MIN, MEM_GIB_MAX = 2, 64
DISK_GIB_MIN, DISK_GIB_MAX = 10, 512
VM_ID_RE = re.compile(r'^[0-9a-f]{32}$')
MAC_RE = re.compile(r'^52:54:00:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$')


class DebianRegistryError(ValueError):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def registry_path(state_dir: Path) -> Path:
    return Path(state_dir) / REGISTRY_FILENAME


def vms_root(state_dir: Path) -> Path:
    return artifacts.debian_root(state_dir) / 'vms'


def vm_dir(state_dir: Path, vm_id: str) -> Path:
    if not isinstance(vm_id, str) or not VM_ID_RE.fullmatch(vm_id):
        raise DebianRegistryError('invalid_vm_id', 'Debian VM 标识无效', 400)
    return vms_root(state_dir) / vm_id


def load_debian_registry(state_dir: Path) -> dict:
    data = registry.read_private(registry_path(state_dir), {'version': 1, 'vms': {}})
    if (type(data) is not dict or set(data) != {'version', 'vms'}
            or data['version'] != 1 or type(data['vms']) is not dict):
        raise DebianRegistryError('invalid_debian_registry', 'Debian 虚拟机注册表格式无效', 500)
    if len(data['vms']) > 64:
        raise DebianRegistryError('registry_limit', 'Debian 虚拟机数量超出上限', 500)
    for name, entry in data['vms'].items():
        registry.validate_name(name)
        if (type(entry) is not dict
                or not VM_ID_RE.fullmatch(str(entry.get('vm_id', '')))
                or not MAC_RE.fullmatch(str(entry.get('mac', '')))
                or type(entry.get('vnc_port')) is not int
                or not VNC_PORT_MIN <= entry['vnc_port'] <= VNC_PORT_MAX
                or entry.get('engine') != 'debian-vz'):
            raise DebianRegistryError('invalid_debian_entry', 'Debian 虚拟机注册项无效', 500)
    return data


def _allocate_mac(existing: dict) -> str:
    used = {entry['mac'] for entry in existing.values()}
    for _ in range(128):
        octets = secrets.token_bytes(3)
        mac = f'52:54:00:{octets[0]:02x}:{octets[1]:02x}:{octets[2]:02x}'
        if mac not in used:
            return mac
    raise DebianRegistryError('mac_exhausted', '无法分配唯一的虚拟机 MAC 地址', 500)


def _allocate_vnc_port(existing: dict) -> int:
    used = {entry['vnc_port'] for entry in existing.values()}
    for port in range(VNC_PORT_MIN, VNC_PORT_MAX + 1):
        if port not in used:
            return port
    raise DebianRegistryError('port_exhausted', '本地 VNC 端口池已满', 409)


def _debian_mihomo_config(private_config: dict) -> dict:
    """Adapt vpn_config's normalized policy for Debian guest VNC + TUN coexistence.

    Preserves MATCH,PROXY and tunneled DNS while excluding the gvproxy management
    subnet (192.168.127.0/24) from TUN capture so host loopback VNC stays reachable.
    """
    cfg = copy.deepcopy(private_config)
    tun = cfg.get('tun')
    if isinstance(tun, dict):
        tun['route-exclude-address'] = ['192.168.127.0/24']
    return cfg


def _write_vpn_files(vdir: Path, stored: vpn_store.StoredVPN) -> dict:
    mihomo_cfg = _debian_mihomo_config(stored.private_config)
    registry.write_private(vdir / 'mihomo-config.json', mihomo_cfg)
    policy = {
        'version': 1,
        'endpoints': [list(ep) for ep in stored.endpoints],
        'summary': stored.summary,
        'digest': stored.digest,
        'updated_at': _now_iso(),
    }
    registry.write_private(vdir / 'vpn-policy.json', policy)
    return policy


def create_debian_vm(
    state_dir: Path,
    *,
    name: str,
    cpus: int = 4,
    memory_gib: int = 4,
    vpn_configuration_id: str | None = None,
    existing_other_names: set[str] | None = None,
) -> dict:
    """Create a new Debian 13 VM by instant APFS CoW cloning from golden template."""
    try:
        registry.validate_name(name)
    except ValueError as exc:
        raise DebianRegistryError('invalid_name', str(exc), 400) from None

    host_cpus = max(CPU_MIN, os.cpu_count() or CPU_MAX_FALLBACK)
    if type(cpus) is not int or not CPU_MIN <= cpus <= host_cpus:
        raise DebianRegistryError('invalid_cpu', f'CPU 核心数必须是 {CPU_MIN} 到 {host_cpus} 之间的整数', 400)
    if type(memory_gib) is not int or not MEM_GIB_MIN <= memory_gib <= MEM_GIB_MAX:
        raise DebianRegistryError('invalid_memory', f'内存大小必须是 {MEM_GIB_MIN} 到 {MEM_GIB_MAX} GiB 的整数', 400)

    gdir = artifacts.golden_dir(state_dir)
    golden_disk = gdir / 'disk.raw'
    golden_efi = gdir / 'efi-vars.bin'
    if not golden_disk.is_file() or not golden_efi.is_file():
        raise DebianRegistryError('golden_not_ready', 'Debian 13 母镜像尚未准备就绪，请先准备或导入母镜像', 409)

    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        all_names = set(data['vms']) | set(existing_other_names or ())
        if any(existing.casefold() == name.casefold() for existing in all_names):
            raise DebianRegistryError('name_exists', '此虚拟机名称已存在；不会覆盖已有 VM', 409)

        vm_id = uuid.uuid4().hex
        mac = _allocate_mac(data['vms'])
        vnc_port = _allocate_vnc_port(data['vms'])
        vnc_secret = secrets.token_hex(4)  # 8-char VncAuth secret (RFB standard max 8 bytes)

        claimed_vpn: vpn_store.StoredVPN | None = None
        if vpn_configuration_id is not None:
            try:
                claimed_vpn = vpn_store.claim_configuration(state_dir, vpn_configuration_id, vm_id)
            except vpn_store.VPNStoreError as exc:
                raise DebianRegistryError('invalid_vpn_ticket', str(exc), 400) from None

        vdir = vm_dir(state_dir, vm_id)
        registry.private_dir(artifacts.debian_root(state_dir))
        registry.private_dir(vms_root(state_dir))
        registry.private_dir(vdir)
        try:
            artifacts.apfs_clone_file(golden_disk, vdir / 'disk.raw')
            shutil.copyfile(golden_efi, vdir / 'efi-vars.bin')
            os.chmod(vdir / 'efi-vars.bin', 0o600)

            disk_bytes = (vdir / 'disk.raw').stat().st_size
            registry.write_private(vdir / 'vnc-secret.json', {'version': 1, 'password': vnc_secret})
            registry.write_private(vdir / 'shares.json', {'version': 1, 'shares': []})

            vpn_summary = None
            if claimed_vpn is not None:
                policy = _write_vpn_files(vdir, claimed_vpn)
                vpn_summary = policy['summary']

            entry = {
                'vm_id': vm_id,
                'name': name,
                'engine': 'debian-vz',
                'os': 'debian-13-arm64',
                'cpus': cpus,
                'memory_gib': memory_gib,
                'disk_gib': round(disk_bytes / (1024 ** 3), 1),
                'mac': mac,
                'vnc_port': vnc_port,
                'vpn_configured': claimed_vpn is not None,
                'created_at': _now_iso(),
            }
            registry.write_private(vdir / 'config.json', entry)
            data['vms'][name] = entry
            registry.write_private(registry_path(state_dir), data)
            return {
                **entry,
                'vpn_summary': vpn_summary,
                'shares': [],
            }
        except Exception:
            shutil.rmtree(vdir, ignore_errors=True)
            raise


def bind_debian_vpn(state_dir: Path, name: str, vpn_configuration_id: str) -> dict:
    """Bind or replace a stopped Debian VM's pinned VPN policy from a validated ticket."""
    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        claim_id = uuid.uuid4().hex
        try:
            claimed = vpn_store.claim_configuration(state_dir, vpn_configuration_id, claim_id)
        except vpn_store.VPNStoreError as exc:
            raise DebianRegistryError('invalid_vpn_ticket', str(exc), 400) from None
        policy = _write_vpn_files(vdir, claimed)
        entry['vpn_configured'] = True
        registry.write_private(vdir / 'config.json', entry)
        registry.write_private(registry_path(state_dir), data)
        return {'ok': True, 'name': name, 'vpn_configured': True, 'vpn_summary': policy['summary']}


def read_debian_shares(state_dir: Path, vm_id: str) -> list[dict]:
    vdir = vm_dir(state_dir, vm_id)
    raw = registry.read_private(vdir / 'shares.json', {'version': 1, 'shares': []})
    if type(raw) is not dict or set(raw) != {'version', 'shares'} or raw['version'] != 1:
        raise DebianRegistryError('invalid_shares', 'Debian 共享目录配置格式无效', 500)
    try:
        return shares_lib.validate_shares(raw['shares'], allow_missing_ids=False)
    except (ValueError, RuntimeError, OSError) as exc:
        raise DebianRegistryError('invalid_shares', str(exc), 400) from None


def save_debian_shares(
    state_dir: Path,
    name: str,
    shares_payload: list,
    *,
    acknowledge_write: bool = False,
) -> list[dict]:
    try:
        validated = shares_lib.validate_shares(shares_payload)
    except (ValueError, RuntimeError, OSError) as exc:
        raise DebianRegistryError('invalid_shares', str(exc), 400) from None

    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        current = read_debian_shares(state_dir, entry['vm_id'])
        old_rw = {(x['path'], x['name']) for x in current if x.get('enabled', True) and x.get('read_only') is False}
        new_rw = {(x['path'], x['name']) for x in validated if x.get('enabled', True) and x.get('read_only') is False}
        if new_rw - old_rw and acknowledge_write is not True:
            raise DebianRegistryError('write_ack_required', '启用读写会允许 VM 修改或删除宿主原目录中的文件，请明确确认', 400)
        registry.write_private(vdir / 'shares.json', {'version': 1, 'shares': validated})
        return validated


def read_vpn_summary(state_dir: Path, vm_id: str) -> dict | None:
    vdir = vm_dir(state_dir, vm_id)
    policy = registry.read_private(vdir / 'vpn-policy.json')
    if not isinstance(policy, dict):
        return None
    summary = policy.get('summary')
    return summary if isinstance(summary, dict) else None


def read_vnc_password(state_dir: Path, vm_id: str) -> str:
    vdir = vm_dir(state_dir, vm_id)
    secret = registry.read_private(vdir / 'vnc-secret.json')
    if not isinstance(secret, dict) or not isinstance(secret.get('password'), str) or not secret['password']:
        raise DebianRegistryError('missing_vnc_secret', '虚拟机 VNC 凭证不可读', 500)
    return secret['password']


def delete_debian_vm(state_dir: Path, name: str, *, confirm_name: str, acknowledge_erase: bool) -> dict:
    if confirm_name != name or acknowledge_erase is not True:
        raise DebianRegistryError('confirmation_required', '永久删除需要完全输入虚拟机名称并勾选确认', 400)
    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        # Safety check: only remove a verified private directory directly under vms_root.
        root_resolved = vms_root(state_dir).resolve(strict=False)
        if vdir.exists():
            registry.safe_path(vdir, must_exist=True)
            info = vdir.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or vdir.resolve(strict=True).parent != root_resolved):
                raise DebianRegistryError('unsafe_delete_target', '虚拟机目录身份未通过安全核对，已取消删除', 500)
            shutil.rmtree(vdir)
        del data['vms'][name]
        registry.write_private(registry_path(state_dir), data)
        return {'ok': True, 'deleted': name}


def disk_usage_mib(state_dir: Path, vm_id: str) -> tuple[float, float]:
    """Return (logical_gib, allocated_mib) for a Debian VM disk."""
    disk = vm_dir(state_dir, vm_id) / 'disk.raw'
    if not disk.is_file():
        return 0.0, 0.0
    st = disk.stat()
    return round(st.st_size / (1024 ** 3), 1), round((st.st_blocks * 512) / (1024 * 1024), 1)
