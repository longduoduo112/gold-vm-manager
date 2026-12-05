"""High-level controller facade for the native Debian 13 ARM64 VZ engine.

Enforces fail-closed live state detection (run.lock + launcher PID + GoldDebianVM PID),
safe orphaned process detection & recovery, pre-spawn status reservations, zero-argv
pure-Python VNC opening + clipboard copy via pbcopy stdin + on-demand password reveal,
and strict gvproxy verification. No import side effects.
"""
from __future__ import annotations

from datetime import datetime, timezone
import errno
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid

import debian_artifacts as artifacts
import debian_registry as dreg
import managed_registry as registry
import process_identity


# Standard FIPS 46-3 DES tables for RFC 6143 / TigerVNC PasswordFile obfuscation.
# Zero external runtime dependencies (never requires /usr/bin/ruby or OpenSSL CLI).
_VNC_DES_KEY = bytes.fromhex('e84ad660c4721ae0')

_DES_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
_DES_FP = (
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
)
_DES_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
_DES_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
_DES_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_DES_E = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)
_DES_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
_DES_S = (
    (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
)


def _des_permute(value: int, width: int, table: tuple[int, ...]) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (width - pos)) & 1)
    return out


def _des_subkeys(key8: bytes) -> tuple[int, ...]:
    key_bits = int.from_bytes(key8, 'big')
    cd = _des_permute(key_bits, 64, _DES_PC1)
    c = (cd >> 28) & 0x0FFFFFFF
    d = cd & 0x0FFFFFFF
    subkeys = []
    for shift in _DES_SHIFTS:
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFFFFFF
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFFFFFF
        subkeys.append(_des_permute((c << 28) | d, 56, _DES_PC2))
    return tuple(subkeys)


_VNC_DES_SUBKEYS = _des_subkeys(_VNC_DES_KEY)


def _des_encrypt_block(block8: bytes, subkeys: tuple[int, ...]) -> bytes:
    if len(block8) != 8:
        raise ValueError('DES block must be 8 bytes')
    data = _des_permute(int.from_bytes(block8, 'big'), 64, _DES_IP)
    left = (data >> 32) & 0xFFFFFFFF
    right = data & 0xFFFFFFFF
    for rk in subkeys:
        expanded = _des_permute(right, 32, _DES_E) ^ rk
        s_out = 0
        for idx in range(8):
            chunk = (expanded >> (42 - idx * 6)) & 0x3F
            row = ((chunk & 0x20) >> 4) | (chunk & 0x01)
            col = (chunk >> 1) & 0x0F
            s_out = (s_out << 4) | _DES_S[idx][(row << 4) | col]
        f_val = _des_permute(s_out, 32, _DES_P)
        left, right = right, left ^ f_val
    preout = (right << 32) | left
    return _des_permute(preout, 64, _DES_FP).to_bytes(8, 'big')


def _vnc_des_obfuscate(password: str) -> bytes:
    """Encode a VNC password into TigerVNC's 8-byte DES-ECB PasswordFile block."""
    raw = password.encode('ascii')[:8].ljust(8, b'\x00')
    return _des_encrypt_block(raw, _VNC_DES_SUBKEYS)


def _reap_process(proc: object) -> None:
    """Reap a detached child process on a daemon thread so it never becomes a zombie."""
    wait = getattr(proc, 'wait', None)
    if callable(wait):
        threading.Thread(target=wait, daemon=True).start()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _gvproxy_config_arg(argv: list[str]) -> str | None:
    for idx, arg in enumerate(argv):
        if arg == '--config' and idx + 1 < len(argv):
            return argv[idx + 1]
        if arg.startswith('--config='):
            return arg[len('--config='):]
    return None


def _tigervnc_viewer() -> Path | None:
    for apps in (Path('/Applications'), Path.home() / 'Applications'):
        viewer = apps / 'TigerVNC.app/Contents/MacOS/vncviewer'
        if viewer.is_file() and os.access(viewer, os.X_OK):
            return viewer
    return None


def _open_tigervnc(viewer: Path, port: int, password: str) -> None:
    # TigerVNC's PasswordFile format is one obfuscated eight-byte DES block.
    # Pass it through an anonymous pipe, never a disk file, clipboard or argv.
    try:
        block = _vnc_des_obfuscate(password)
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as reader:
            with os.fdopen(write_fd, 'wb') as writer:
                writer.write(block)
            proc = subprocess.Popen(
                [str(viewer), '-Shared', '-PasswordFile', '/dev/stdin', f'127.0.0.1::{port}'],
                stdin=reader, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        _reap_process(proc)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise DebianControllerError('无法启动 TigerVNC 桌面连接', 'open_vnc_failed', 500) from exc


class DebianControllerError(ValueError):
    def __init__(self, message: str, code: str = 'debian_error', status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class DebianController:
    """Thread-safe controller managing native Debian 13 VMs under state_dir/debian/."""

    def __init__(self, state_dir: Path, source_dir: Path, *, event_cb=None) -> None:
        self.state_dir = Path(state_dir)
        self.source_dir = Path(source_dir)
        self._event_cb = event_cb
        self.lock = threading.RLock()
        self.operations: dict[str, dict] = {}
        self.errors: dict[str, str] = {}

    def _emit(self, vm: str, action: str, message: str, level: str = 'info') -> None:
        if callable(self._event_cb):
            self._event_cb(vm, action, message, level)

    def _status_file(self, vm_id: str) -> tuple[dict | None, bool]:
        """Return (status_dict_or_None, corrupt_flag)."""
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        path = vdir / 'status.json'
        if not path.exists() and not path.is_symlink():
            return {}, False
        try:
            data = registry.read_private(path)
            if isinstance(data, dict):
                return data, False
            return None, True
        except (ValueError, OSError):
            return None, True

    def _pid_probe(self, pid: object, predicate) -> tuple[str, int | None]:
        """Return ('match', pid), ('dead', None), ('other', None), or ('uncertain', None).

        If a PID is alive (kill(0) succeeds or EPERM) yet its argv cannot be read,
        return ('uncertain', None) so callers fail closed to 'unknown' instead of 'stopped'.
        """
        if type(pid) is not int or pid <= 1:
            return 'dead', None
        try:
            os.kill(pid, 0)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return 'dead', None
            return 'uncertain', None
        try:
            argv = process_identity.arguments(pid)
        except (OSError, ValueError):
            return 'uncertain', None
        if not argv:
            return 'uncertain', None
        return ('match', pid) if predicate(argv) else ('other', None)

    def _pid_matches(self, pid: object, predicate) -> int | None:
        kind, matched = self._pid_probe(pid, predicate)
        return matched if kind == 'match' else None

    def _launcher_probe(self, vm_id: str, status: dict) -> tuple[str, int | None]:
        return self._pid_probe(
            status.get('launcher_pid'),
            lambda argv: (
                any(Path(a).name == 'debian_launcher.py' for a in argv)
                and any(argv[i:i + 2] == ['--vm-id', vm_id] for i in range(len(argv) - 1))
            ),
        )

    def _vm_child_probe(self, vm_id: str, status: dict) -> tuple[str, int | None]:
        expected_disk = str(dreg.vm_dir(self.state_dir, vm_id) / 'disk.raw')
        return self._pid_probe(
            status.get('vm_pid'),
            lambda argv: (
                any(Path(a).name == artifacts.HELPER_NAME for a in argv)
                and any(argv[i:i + 2] == ['--disk', expected_disk] for i in range(len(argv) - 1))
            ),
        )

    def _gvproxy_alive(self, vm_id: str, status: dict) -> int | None:
        expected_cfg = status.get('gvproxy_config')
        run_prefix = f'run-{vm_id[:8]}-'

        def _matches(argv: list[str]) -> bool:
            if not any(Path(a).name in ('gvproxy', 'gvproxy-darwin') for a in argv):
                return False
            cfg = _gvproxy_config_arg(argv)
            if not cfg:
                return False
            if isinstance(expected_cfg, str) and expected_cfg:
                return cfg == expected_cfg
            return any(part.startswith(run_prefix) for part in Path(cfg).parts)

        return self._pid_matches(status.get('gvproxy_pid'), _matches)

    def _live_state(self, vm_id: str) -> tuple[str, dict, int | None]:
        """Fail-closed live state inspection: never treat uncertain/locked state as stopped."""
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        status, corrupt = self._status_file(vm_id)
        locked = dreg.is_vm_run_locked(vdir)
        if corrupt or status is None:
            return 'unknown', {}, None

        l_kind, launcher_pid = self._launcher_probe(vm_id, status)
        v_kind, vm_pid = self._vm_child_probe(vm_id, status)

        if v_kind == 'uncertain' or l_kind == 'uncertain':
            return 'unknown', status, None

        if l_kind == 'match' and launcher_pid is not None:
            st = status.get('state')
            if st == 'stopping':
                return 'stopping', status, launcher_pid
            if st == 'starting':
                return 'starting', status, launcher_pid
            return 'running', status, launcher_pid

        # Only when positively verified that launcher is dead/other AND GoldDebianVM --disk matches this VM!
        if l_kind in ('dead', 'other') and v_kind == 'match' and vm_pid is not None:
            return 'orphaned', status, vm_pid

        # Fail closed whenever run.lock is held by an unknown holder!
        if locked:
            return 'unknown', status, None

        # Pre-spawn reservation still within grace window (5s) -> starting!
        if status.get('state') == 'starting':
            started = status.get('started_unix')
            if isinstance(started, (int, float)) and time.time() - started < 5.0:
                return 'starting', status, None

        if status.get('state') in ('failed', 'failed-closed'):
            return 'stopped', status, None
        return 'stopped', status, None

    def state(self) -> dict:
        with self.lock:
            gstatus = artifacts.golden_status(self.state_dir, source_dir=self.source_dir)
            try:
                reg = dreg.load_debian_registry(self.state_dir)
            except (dreg.DebianRegistryError, ValueError, OSError) as exc:
                raise DebianControllerError(str(exc), 'invalid_debian_registry', 500) from None

            vms = []
            for name, entry in sorted(reg['vms'].items()):
                vm_id = entry['vm_id']
                read_err: str | None = None
                try:
                    vm_state, status, _ = self._live_state(vm_id)
                    logical_gib, allocated_mib = dreg.disk_usage_mib(self.state_dir, vm_id)
                    shares = dreg.read_debian_shares_for_ui(self.state_dir, vm_id)
                    vpn_summary = dreg.read_vpn_summary(self.state_dir, vm_id)
                except (dreg.DebianRegistryError, ValueError, OSError) as exc:
                    vm_state = 'unknown'
                    status = {}
                    logical_gib = entry.get('disk_gib', 16.0)
                    allocated_mib = 0.0
                    shares = []
                    vpn_summary = None
                    read_err = f'虚拟机状态或配置文件异常：{str(exc)[:120]}'

                is_active = vm_state in ('starting', 'running', 'stopping')
                active_shares = status.get('active_shares', []) if is_active else []
                pkt = status.get('packet_stats') if isinstance(status.get('packet_stats'), dict) else {}
                last_err = read_err or self.errors.get(name)
                if not last_err and status.get('state') in ('failed', 'failed-closed'):
                    last_err = f'上次启动或运行异常退出（{status.get("error_type") or "unknown"}）'
                elif not last_err and vm_state == 'orphaned':
                    last_err = '检测到启动器已退出但虚拟化引擎仍在运行（孤儿进程），请先安全回收再启动'
                elif not last_err and vm_state == 'unknown':
                    last_err = '虚拟机运行锁或进程状态异常，已锁定删除与修改操作，请先核查进程'

                vms.append({
                    'id': name,
                    'vm_id': vm_id,
                    'name': name,
                    'engine': 'debian-vz',
                    'os': entry.get('os', 'debian-13-arm64'),
                    'state': vm_state,
                    'cpu': entry['cpus'],
                    'memory_gib': entry['memory_gib'],
                    'disk_gib': logical_gib or entry.get('disk_gib', 16.0),
                    'allocated_mib': allocated_mib,
                    'vnc_port': entry['vnc_port'],
                    'vnc_ready': bool(vm_state == 'running' and status.get('vnc_ready')),
                    'vpn_configured': bool(entry.get('vpn_configured')),
                    'vpn_summary': vpn_summary,
                    'network': {
                        'runtime_mode': status.get('network_mode') if is_active else None,
                        'mode': status.get('network_mode', 'protected' if entry.get('vpn_configured') else 'offline'),
                        'protected': True,
                        'packet_counters': pkt.get('counters', {}),
                        'active_flows': pkt.get('flows', 0),
                    },
                    'shares': shares,
                    'active_shares': active_shares,
                    'busy': name in self.operations or vm_state in ('starting', 'stopping'),
                    'operation': self.operations.get(name),
                    'last_error': last_err,
                    'created_at': entry.get('created_at'),
                })

            return {
                'ok': True,
                'engine': gstatus,
                'golden_build': self.golden_build_status(),
                'vms': vms,
            }

    def _golden_build_path(self) -> Path:
        return artifacts.debian_root(self.state_dir) / 'golden-build.json'

    def _builder_pid(self, job: dict) -> int | None:
        pid = job.get('pid')
        jid = job.get('job_id')
        if type(pid) is not int or pid <= 1 or type(jid) is not str:
            return None
        return self._pid_matches(
            pid,
            lambda argv: (
                any(Path(a).name == 'debian_builder.py' for a in argv)
                and any(argv[i:i + 2] == ['--job-id', jid] for i in range(len(argv) - 1))
            ),
        )

    def _builder_alive(self, job: dict) -> bool:
        return self._builder_pid(job) is not None

    def golden_build_status(self) -> dict | None:
        path = self._golden_build_path()
        try:
            job = registry.read_private(path)
        except (ValueError, OSError):
            return None
        if not isinstance(job, dict):
            return None
        phase = job.get('phase')
        active_phases = ('queued', 'preparing_tools', 'downloading_debian', 'compiling_engine', 'extracting_disk',
                         'installing_desktop_claude', 'importing_golden')
        if phase in active_phases and not self._builder_alive(job):
            # Bounded 15s grace window for pre-spawn queued state (pid=None); never stays stuck forever!
            if phase == 'queued' and job.get('pid') is None:
                started_at = job.get('started_at')
                try:
                    age = (datetime.now(timezone.utc) - datetime.fromisoformat(str(started_at))).total_seconds()
                except ValueError:
                    age = 999.0
                if 0 <= age < 15.0:
                    return {**job, 'active': True}
            return {
                **job,
                'phase': 'interrupted',
                'active': False,
                'message': '母镜像构建进程已退出，未完成构建；可重新发起构建。',
            }
        return {
            **job,
            'active': phase in active_phases,
        }

    def start_golden_build(self, payload: dict) -> dict:
        allowed = {'disk_gib', 'proxy_port', 'staged_tar', 'mirror'}
        if type(payload) is not dict or set(payload) - allowed:
            raise DebianControllerError('构建母镜像请求格式错误')
        disk_gib = payload.get('disk_gib', 16)
        if type(disk_gib) is not int or not 12 <= disk_gib <= 64:
            raise DebianControllerError('母镜像磁盘容量必须是 12 到 64 GiB 之间的整数')
        proxy_port = payload.get('proxy_port')
        if proxy_port is not None and (type(proxy_port) is not int or not 1024 <= proxy_port <= 65535):
            raise DebianControllerError('本机回环代理端口必须是 1024 到 65535 之间的整数')
        try:
            mirror = artifacts.validate_debian_mirror(payload.get('mirror'))
        except artifacts.DebianArtifactError as exc:
            raise DebianControllerError(str(exc), exc.code, 400) from None
        staged_tar = payload.get('staged_tar')
        if staged_tar is not None:
            if type(staged_tar) is not str:
                raise DebianControllerError('本地 Debian 镜像路径格式无效')
            try:
                registry.safe_path(Path(staged_tar), must_exist=True)
            except ValueError as exc:
                raise DebianControllerError(str(exc), 'invalid_staged_tar', 400) from None

        with self.lock:
            if '__golden__' in self.operations:
                raise DebianControllerError('已有母镜像准备或构建任务正在进行中，请稍候', 'busy', 409)
            current = self.golden_build_status()
            if current and current.get('active'):
                raise DebianControllerError('已有 Debian 13 母镜像正在构建中，请等待当前任务完成', 'busy', 409)
            self.operations['__golden__'] = {'action': 'build-golden', 'started_at': _now_iso()}

        try:
            job_id = uuid.uuid4().hex
            status_path = self._golden_build_path()
            registry.private_dir(artifacts.debian_root(self.state_dir))
            logs_dir = self.state_dir / 'logs'
            registry.private_dir(logs_dir)
            logfile = logs_dir / f'debian-golden-{job_id[:8]}-{uuid.uuid4().hex[:6]}.log'
            if logfile.is_symlink():
                raise DebianControllerError('构建日志路径异常', 'unsafe_log', 500)

            builder = registry.safe_path(self.source_dir / 'debian_builder.py', must_exist=True)
            argv = [
                sys.executable, '-B', str(builder),
                '--state-dir', str(self.state_dir),
                '--source-dir', str(self.source_dir),
                '--disk-gib', str(disk_gib),
                '--status-file', str(status_path),
                '--job-id', job_id,
            ]
            if proxy_port is not None:
                argv.extend(['--proxy-port', str(proxy_port)])
            if mirror != 'official':
                argv.extend(['--mirror', mirror])
            if staged_tar is not None:
                argv.extend(['--debian-tar-xz', staged_tar])

            env = {
                'HOME': str(registry.HOME),
                'PATH': '/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin',
                'LANG': 'en_US.UTF-8',
                'PYTHONNOUSERSITE': '1',
                'PYTHONDONTWRITEBYTECODE': '1',
            }
            timeout_override = os.environ.get('GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS', '').strip()
            if timeout_override.isdigit() and 1 <= len(timeout_override) <= 5:
                env['GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS'] = timeout_override

            # Prepare log file BEFORE writing queued record and spawning worker.
            now_iso = _now_iso()
            job = {
                'version': 1,
                'job_id': job_id,
                'pid': None,
                'phase': 'queued',
                'progress': 2,
                'message': '已启动 Debian 13 母镜像构建任务，正在准备官方镜像…',
                'started_at': now_iso,
                'updated_at': now_iso,
                'error': None,
            }
            try:
                with logfile.open('x', encoding='utf-8') as log:
                    os.chmod(logfile, 0o600)
                    # Write queued record BEFORE spawning worker so parent NEVER overwrites worker's terminal failure!
                    registry.write_private(status_path, job)
                    proc = subprocess.Popen(
                        argv,
                        stdin=subprocess.DEVNULL,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        env=env,
                        cwd=str(self.source_dir),
                        start_new_session=True,
                        close_fds=True,
                    )
                _reap_process(proc)
            except OSError as exc:
                try:
                    registry.write_private(status_path, {
                        **job,
                        'phase': 'failed',
                        'progress': 0,
                        'message': '无法启动母镜像构建进程',
                        'updated_at': _now_iso(),
                        'error': type(exc).__name__,
                    })
                except (ValueError, OSError):
                    pass
                raise DebianControllerError('无法启动母镜像构建进程', 'build_spawn_failed', 500) from None
        finally:
            with self.lock:
                self.operations.pop('__golden__', None)

        self._emit('debian-golden', 'build', '已启动从零构建 Debian 13 + Claude Desktop 母镜像任务')
        return {'ok': True, 'job': {**job, 'pid': proc.pid, 'active': True}}

    def cancel_golden_build(self, payload: dict | None = None) -> dict:
        if payload is not None and (type(payload) is not dict or payload != {}):
            raise DebianControllerError('取消母镜像构建请求格式错误')
        with self.lock:
            job = self.golden_build_status()
            if not job or not job.get('active'):
                raise DebianControllerError('当前没有正在运行的 Debian 母镜像构建任务', 'wrong_state', 409)
            pid = self._builder_pid(job)
            if pid is None:
                raise DebianControllerError('母镜像构建进程尚未就绪或已退出，无法取消', 'wrong_state', 409)
            try:
                pgid = os.getpgid(pid)
                if pgid <= 1 or pgid == os.getpgrp():
                    os.kill(pid, signal.SIGTERM)
                else:
                    os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                raise DebianControllerError('母镜像构建进程已退出', 'wrong_state', 409) from None
            except PermissionError:
                raise DebianControllerError('无权终止母镜像构建进程', 'cancel_failed', 500) from None
            job_id = job.get('job_id')

        self._emit('debian-golden', 'cancel', '已请求取消 Debian 13 母镜像构建任务')
        return {'ok': True, 'job_id': job_id, 'message': '已发送取消信号，正在停止母镜像构建任务'}

    def prepare_golden(self, payload: dict) -> dict:
        if type(payload) is not dict:
            raise DebianControllerError('母镜像准备请求格式错误')
        mode = payload.get('mode')
        if mode == 'import':
            if set(payload) - {'mode', 'disk_path', 'efi_path', 'label'}:
                raise DebianControllerError('导入母镜像参数无效')
            disk_path = payload.get('disk_path')
            efi_path = payload.get('efi_path')
            if type(disk_path) is not str or type(efi_path) is not str:
                raise DebianControllerError('请提供规范的母镜像 disk.raw 和 efi-vars.bin 绝对路径')
            try:
                src_disk = registry.safe_path(Path(disk_path), must_exist=True)
                src_efi = registry.safe_path(Path(efi_path), must_exist=True)
            except ValueError as exc:
                raise DebianControllerError(str(exc), 'invalid_import_source', 400) from None
            deb_root = artifacts.debian_root(self.state_dir).resolve(strict=False)
            for candidate in (src_disk, src_efi):
                if candidate == deb_root or deb_root in candidate.parents:
                    raise DebianControllerError('不能从应用私有 Debian 目录内部导入母镜像文件', 'invalid_import_source', 400)

            with self.lock:
                if '__golden__' in self.operations:
                    raise DebianControllerError('已有母镜像准备或构建任务正在进行中，请稍候', 'busy', 409)
                current = self.golden_build_status()
                if current and current.get('active'):
                    raise DebianControllerError('已有 Debian 13 母镜像正在构建中，请等待当前任务完成', 'busy', 409)
                self.operations['__golden__'] = {'action': 'prepare-import', 'started_at': _now_iso()}

            try:
                try:
                    meta = artifacts.import_golden_template(
                        self.state_dir,
                        src_disk,
                        src_efi,
                        label=str(payload.get('label') or 'Debian 13 ARM64 + Claude Desktop + Chromium'),
                    )
                    artifacts.ensure_helper_binary(self.source_dir, artifacts.debian_root(self.state_dir) / 'bin')
                except (artifacts.DebianArtifactError, ValueError, OSError) as exc:
                    code = getattr(exc, 'code', 'golden_import_failed')
                    raise DebianControllerError(str(exc), code, 400) from None
            finally:
                with self.lock:
                    self.operations.pop('__golden__', None)

            self._emit('debian-golden', 'prepare', '已通过 APFS 写时复制发布新代际 Debian 13 母镜像')
            return {'ok': True, 'template': meta, 'engine': artifacts.golden_status(self.state_dir, source_dir=self.source_dir)}

        if mode == 'ensure-tools':
            if set(payload) - {'mode', 'download_mihomo', 'download_gvproxy', 'staged_mihomo_gz', 'proxy_port'}:
                raise DebianControllerError('工具准备参数无效')
            allow_dl_mihomo = payload.get('download_mihomo') is True
            allow_dl_gvproxy = payload.get('download_gvproxy', allow_dl_mihomo) is True
            proxy_port = payload.get('proxy_port')
            if proxy_port is not None and (type(proxy_port) is not int or not 1024 <= proxy_port <= 65535):
                raise DebianControllerError('代理端口无效')
            staged = Path(payload['staged_mihomo_gz']) if isinstance(payload.get('staged_mihomo_gz'), str) else None

            with self.lock:
                if '__golden__' in self.operations:
                    raise DebianControllerError('已有母镜像准备或构建任务正在进行中，请稍候', 'busy', 409)
                current = self.golden_build_status()
                if current and current.get('active'):
                    raise DebianControllerError('已有 Debian 13 母镜像正在构建中，请等待当前任务完成', 'busy', 409)
                self.operations['__golden__'] = {'action': 'prepare-ensure-tools', 'started_at': _now_iso()}

            try:
                try:
                    artifacts.ensure_helper_binary(self.source_dir, artifacts.debian_root(self.state_dir) / 'bin')
                    artifacts.ensure_debian_gvproxy(
                        self.state_dir,
                        allow_download=allow_dl_gvproxy,
                        proxy_port=proxy_port,
                    )
                    if allow_dl_mihomo or staged is not None:
                        artifacts.ensure_mihomo_linux(
                            self.state_dir,
                            allow_download=allow_dl_mihomo,
                            staged_gz=staged,
                            proxy_port=proxy_port,
                        )
                except (artifacts.DebianArtifactError, ValueError, OSError) as exc:
                    code = getattr(exc, 'code', 'tools_prepare_failed')
                    raise DebianControllerError(str(exc), code, 409) from None
            finally:
                with self.lock:
                    self.operations.pop('__golden__', None)

            self._emit('debian-golden', 'prepare', '已编译签名 GoldDebianVM、验签 Red Hat gvproxy 并校验 Mihomo')
            return {'ok': True, 'engine': artifacts.golden_status(self.state_dir, source_dir=self.source_dir)}

        raise DebianControllerError('不支持的母镜像准备模式（仅支持 import 或 ensure-tools）')

    def create_vm(self, payload: dict, *, existing_other_names: set[str] | None = None) -> dict:
        allowed = {'name', 'cpus', 'memory_gib', 'vpn_configuration_id', 'acknowledge_normalization'}
        if type(payload) is not dict or set(payload) - allowed:
            raise DebianControllerError('新建 Debian VM 请求格式错误')
        name = payload.get('name')
        cpus = payload.get('cpus', 4)
        memory_gib = payload.get('memory_gib', 4)
        vpn_id = payload.get('vpn_configuration_id')
        ack_norm = payload.get('acknowledge_normalization', False)
        if vpn_id is not None and type(vpn_id) is not str:
            raise DebianControllerError('VPN 配置票据格式无效')
        if type(ack_norm) is not bool:
            raise DebianControllerError('规范化确认参数格式无效')
        try:
            registry.validate_name(name)
        except ValueError as exc:
            raise DebianControllerError(str(exc), 'invalid_name', 400) from None

        with self.lock:
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)
            self.operations[name] = {'action': 'create', 'started_at': _now_iso()}

        try:
            try:
                created = dreg.create_debian_vm(
                    self.state_dir,
                    name=name,
                    cpus=cpus,
                    memory_gib=memory_gib,
                    vpn_configuration_id=vpn_id,
                    acknowledge_normalization=ack_norm,
                    existing_other_names=existing_other_names,
                )
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            except artifacts.DebianArtifactError as exc:
                raise DebianControllerError(str(exc), exc.code, 409) from None
        finally:
            with self.lock:
                self.operations.pop(name, None)

        self._emit(name, 'create', f'已秒级克隆新建 Debian 13 虚拟机（{cpus} vCPU / {memory_gib} GiB）')
        return {'ok': True, 'vm': created}

    def bind_vpn(self, name: str, payload: dict) -> dict:
        if (type(payload) is not dict
                or not {'vpn_configuration_id'} <= set(payload) <= {'vpn_configuration_id', 'acknowledge_normalization'}
                or type(payload['vpn_configuration_id']) is not str
                or type(payload.get('acknowledge_normalization', False)) is not bool):
            raise DebianControllerError('绑定 VPN 节点请求格式错误')
        ack_norm = payload.get('acknowledge_normalization', False) is True

        with self.lock:
            entry = self._require_entry(name)
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再绑定 VPN', 'busy', 409)
            vm_state, _, _ = self._live_state(entry['vm_id'])
            if vm_state != 'stopped':
                raise DebianControllerError('修改独立 VPN 节点前请先确保虚拟机已完全关机', 'wrong_state', 409)
            self.operations[name] = {'action': 'bind-vpn', 'started_at': _now_iso()}

        try:
            try:
                res = dreg.bind_debian_vpn(
                    self.state_dir,
                    name,
                    payload['vpn_configuration_id'],
                    acknowledge_normalization=ack_norm,
                )
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
        finally:
            with self.lock:
                self.operations.pop(name, None)

        self._emit(name, 'vpn', '已原子绑定独立 VPN 节点与数据包硬锁策略（下次启动生效）')
        return res

    def save_shares(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) - {'shares', 'acknowledge_write'}:
            raise DebianControllerError('共享目录请求格式错误')
        with self.lock:
            entry = self._require_entry(name)
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后保存', 'busy', 409)
            self.operations[name] = {'action': 'save-shares', 'started_at': _now_iso()}

        try:
            try:
                shares = dreg.save_debian_shares(
                    self.state_dir,
                    name,
                    payload.get('shares'),
                    acknowledge_write=payload.get('acknowledge_write') is True,
                )
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            vm_state, _, _ = self._live_state(entry['vm_id'])
        finally:
            with self.lock:
                self.operations.pop(name, None)

        msg = '共享配置已保存；关机后下次启动生效' if vm_state != 'stopped' else '共享配置已保存，下次启动时通过 VirtioFS 挂载'
        self._emit(name, 'shares', '已更新 Debian VM 共享目录配置')
        return {'ok': True, 'shares': shares, 'message': msg}

    def delete_vm(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) != {'confirm_name', 'acknowledge_erase'}:
            raise DebianControllerError('删除请求格式错误')
        with self.lock:
            entry = self._require_entry(name)
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再删除', 'busy', 409)
            vm_state, _, _ = self._live_state(entry['vm_id'])
            if vm_state != 'stopped':
                raise DebianControllerError(
                    '删除前请先正常关机；运行中、关机中、孤儿或状态异常的 VM 禁止删除',
                    'wrong_state',
                    409,
                )
            self.operations[name] = {'action': 'delete', 'started_at': _now_iso()}

        try:
            try:
                res = dreg.delete_debian_vm(
                    self.state_dir,
                    name,
                    confirm_name=payload['confirm_name'],
                    acknowledge_erase=payload['acknowledge_erase'],
                )
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            with self.lock:
                self.errors.pop(name, None)
        finally:
            with self.lock:
                self.operations.pop(name, None)

        self._emit(name, 'delete', '已永久删除 Debian 虚拟机及其虚拟磁盘')
        return res

    def _require_entry(self, name: str) -> dict:
        try:
            reg = dreg.load_debian_registry(self.state_dir)
        except dreg.DebianRegistryError as exc:
            raise DebianControllerError(str(exc), exc.code, exc.status) from None
        except (ValueError, OSError):
            raise DebianControllerError('Debian 虚拟机注册表不可读或已损坏', 'invalid_debian_registry', 500) from None
        entry = reg['vms'].get(name)
        if entry is None:
            raise DebianControllerError('未知 Debian 虚拟机', 'unknown_vm', 404)
        return entry

    def _verify_gvproxy_listening(self, vm_id: str, status: dict, vnc_port: int) -> None:
        gv_pid = self._gvproxy_alive(vm_id, status)
        if gv_pid is None:
            raise DebianControllerError('当前 VM 的 gvproxy 网络进程未就绪，已拒绝连接本地端口', 'vnc_unverified', 409)
        # Connecting just to check a port opens an incomplete VNC handshake.
        # Check the listener's owner without sending traffic to the guest.
        try:
            listener = subprocess.run(
                ['/usr/sbin/lsof', '-nP', '-a', '-p', str(gv_pid),
                 f'-iTCP@127.0.0.1:{vnc_port}', '-sTCP:LISTEN', '-Fn'],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3,
            )
        except (OSError, subprocess.TimeoutExpired):
            listener = None
        if (listener is None or listener.returncode != 0
                or f'n127.0.0.1:{vnc_port}' not in listener.stdout.splitlines()):
            raise DebianControllerError('桌面端口尚未就绪，请稍后再打开桌面', 'vnc_not_ready', 409)

    def _cleanup_vm_run_dirs(self, vm_id: str) -> None:
        tmp_dir = artifacts.debian_root(self.state_dir) / 'tmp'
        if not tmp_dir.is_dir() or tmp_dir.is_symlink():
            return
        tmp_resolved = tmp_dir.resolve(strict=True)
        for entry in tmp_dir.glob(f'run-{vm_id[:8]}-*'):
            try:
                if entry.is_symlink() or not entry.is_dir():
                    continue
                info = entry.lstat()
                if info.st_uid != os.getuid():
                    continue
                if entry.resolve(strict=True).parent != tmp_resolved:
                    continue
                shutil.rmtree(entry, ignore_errors=True)
            except OSError:
                continue

    def _recover_orphaned(self, vm_id: str, status: dict) -> dict:
        """Safely terminate verified orphaned GoldDebianVM + gvproxy processes and clean run dirs."""
        l_kind, _ = self._launcher_probe(vm_id, status)
        if l_kind not in ('dead', 'other'):
            raise DebianControllerError('启动器进程仍在运行或状态不确定，已取消孤儿回收', 'wrong_state', 409)

        v_kind, vm_pid = self._vm_child_probe(vm_id, status)
        if v_kind != 'match' or vm_pid is None:
            raise DebianControllerError('未核实到属于此虚拟机的孤儿引擎进程，已取消回收', 'wrong_state', 409)

        launcher_pid = status.get('launcher_pid')
        if type(launcher_pid) is int and launcher_pid > 1:
            try:
                helper_pgid = os.getpgid(vm_pid)
            except ProcessLookupError:
                helper_pgid = None
            except OSError:
                raise DebianControllerError('无法核验孤儿引擎进程组，已拒绝发送信号', 'wrong_state', 409) from None
            if helper_pgid is not None and helper_pgid != launcher_pid:
                raise DebianControllerError('孤儿引擎进程组与启动器记录不一致，已拒绝发送信号', 'wrong_state', 409)

        # Send graceful SIGUSR2 first, wait briefly, then escalate to SIGTERM if still alive.
        try:
            os.kill(vm_pid, signal.SIGUSR2)
        except ProcessLookupError:
            pass
        except PermissionError:
            raise DebianControllerError('无权终止孤儿引擎进程', 'recover_failed', 500) from None

        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            kind, _ = self._vm_child_probe(vm_id, status)
            if kind in ('dead', 'other'):
                break
            time.sleep(0.1)

        kind, still_pid = self._vm_child_probe(vm_id, status)
        if kind == 'match' and still_pid == vm_pid:
            try:
                os.kill(vm_pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except PermissionError:
                raise DebianControllerError('无权终止孤儿引擎进程', 'recover_failed', 500) from None
            term_deadline = time.monotonic() + 1.5
            while time.monotonic() < term_deadline:
                kind2, _ = self._vm_child_probe(vm_id, status)
                if kind2 in ('dead', 'other'):
                    break
                time.sleep(0.1)

        # Terminate gvproxy ONLY if positively verified via --config matching this VM.
        gv_pid = self._gvproxy_alive(vm_id, status)
        if gv_pid is not None:
            try:
                os.kill(gv_pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass

        self._cleanup_vm_run_dirs(vm_id)

        vdir = dreg.vm_dir(self.state_dir, vm_id)
        if not dreg.is_vm_run_locked(vdir) and self._vm_child_probe(vm_id, status)[0] in ('dead', 'other'):
            try:
                updated = dict(status)
                updated['state'] = 'stopped'
                updated['ended_unix'] = time.time()
                registry.write_private(vdir / 'status.json', updated)
            except (ValueError, OSError):
                pass

        return {'ok': True, 'message': '已安全回收孤儿虚拟机进程并清理临时运行目录'}

    def action(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) - {'action', 'confirm_name', 'network_mode'}:
            raise DebianControllerError('操作请求格式错误')
        act = payload.get('action')
        if act not in ('start', 'shutdown', 'force-stop', 'recover', 'open-vnc', 'copy-vnc-password', 'reveal-vnc-password'):
            raise DebianControllerError('不支持此 Debian VM 操作')
        if act == 'force-stop' and payload.get('confirm_name') != name:
            raise DebianControllerError('请在确认对话框中确认强制停止该虚拟机', 'confirmation_required', 400)
        if act == 'recover' and 'confirm_name' in payload and payload.get('confirm_name') != name:
            raise DebianControllerError('请在确认对话框中确认回收该虚拟机', 'confirmation_required', 400)

        emit_args: tuple[str, str, str] | None = None
        result: dict | None = None

        with self.lock:
            entry = self._require_entry(name)
            vm_id = entry['vm_id']
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)
            vm_state, status, pid = self._live_state(vm_id)

            if act == 'start':
                if vm_state in ('starting', 'running', 'stopping'):
                    return {'ok': True, 'message': '此 Debian VM 已在运行或过渡状态中'}
                if vm_state == 'orphaned':
                    raise DebianControllerError('检测到残留孤儿引擎进程，请先执行安全回收再启动', 'orphaned_state', 409)
                if vm_state == 'unknown':
                    raise DebianControllerError('虚拟机状态异常或存在未释放运行锁，已拒绝重复启动', 'unknown_state', 409)
                requested_mode = payload.get('network_mode')
                if requested_mode is None:
                    mode = 'protected' if entry.get('vpn_configured') else 'offline'
                elif requested_mode in ('protected', 'offline'):
                    mode = requested_mode
                else:
                    raise DebianControllerError('不支持的网络模式（仅支持 protected 或 offline）')
                if mode == 'protected' and not entry.get('vpn_configured'):
                    raise DebianControllerError('请先为此虚拟机绑定独立 VPN 节点，或选择离线沙箱模式启动', 'vpn_required', 409)
                self.operations[name] = {'action': 'start', 'started_at': _now_iso()}
                start_mode = mode
                vnc_port = int(entry['vnc_port'])
            elif act == 'recover' or (act == 'force-stop' and vm_state == 'orphaned'):
                if vm_state != 'orphaned':
                    raise DebianControllerError('当前 VM 未处于可安全回收的孤儿进程状态', 'wrong_state', 409)
                self.operations[name] = {'action': 'recover', 'started_at': _now_iso()}
            elif act == 'shutdown':
                if vm_state not in ('running', 'stopping') or pid is None:
                    raise DebianControllerError('此 VM 未在运行中', 'wrong_state', 409)
                try:
                    os.kill(pid, signal.SIGUSR2)
                except ProcessLookupError:
                    raise DebianControllerError('此 VM 进程已退出', 'wrong_state', 409) from None
                emit_args = (name, 'shutdown', '已发送 ACPI 正常关机请求（不会自动强停）')
                result = {'ok': True, 'message': '已请求 Debian 正常关机；如长时间未响应请手动选择强制停止'}
            elif act == 'force-stop':
                if vm_state not in ('starting', 'running', 'stopping') or pid is None:
                    raise DebianControllerError('此 VM 未在运行中', 'wrong_state', 409)
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    raise DebianControllerError('此 VM 进程已退出', 'wrong_state', 409) from None
                emit_args = (name, 'force-stop', '已发送强制停止信号（用户明确确认）')
                result = {'ok': True, 'message': '正在强制停止 Debian 虚拟机'}
            elif act == 'open-vnc':
                if vm_state != 'running':
                    raise DebianControllerError('请先启动虚拟机再打开桌面窗口', 'wrong_state', 409)
                vnc_port = int(entry['vnc_port'])
                self.operations[name] = {'action': 'open-vnc', 'started_at': _now_iso()}
            elif act == 'copy-vnc-password':
                if vm_state in ('unknown', 'orphaned'):
                    raise DebianControllerError('虚拟机状态异常，暂时无法复制桌面密码', 'wrong_state', 409)
                self.operations[name] = {'action': 'copy-vnc-password', 'started_at': _now_iso()}
            elif act == 'reveal-vnc-password':
                if vm_state in ('unknown', 'orphaned'):
                    raise DebianControllerError('虚拟机状态异常，暂时无法查看桌面密码', 'wrong_state', 409)
                try:
                    password = dreg.read_vnc_password(self.state_dir, vm_id)
                except dreg.DebianRegistryError as exc:
                    raise DebianControllerError(str(exc), exc.code, exc.status) from None
                return {'ok': True, 'password': password}

        if result is not None:
            if emit_args is not None:
                self._emit(*emit_args)
            return result

        # Execute blocking actions outside self.lock, always clearing self.operations in finally.
        try:
            if act == 'start':
                gstatus = artifacts.golden_status(self.state_dir, source_dir=self.source_dir)
                if not gstatus['gvproxy_ready']:
                    raise DebianControllerError('缺少经 Red Hat 签名的 gvproxy 网络后端，请先点击「准备引擎与 Mihomo」', 'gvproxy_missing', 409)
                if start_mode == 'protected' and not gstatus['mihomo_ready']:
                    raise DebianControllerError('缺少已校验的 Linux ARM64 Mihomo 核心，请先在准备工具中下载校验', 'mihomo_missing', 409)

                self._spawn_launcher(name, vm_id, start_mode, vnc_port)
                msg = ('正在启动受保护 Debian 13 虚拟机（独立 Mihomo + DebianPacketPolicy 硬锁出口）'
                       if start_mode == 'protected'
                       else '正在以纯离线沙箱模式启动 Debian 13 虚拟机（无外网出口）')
                emit_args = (name, 'start', msg)
                result = {'ok': True, 'message': msg, 'network_mode': start_mode}
            elif act == 'recover' or (act == 'force-stop' and vm_state == 'orphaned'):
                result = self._recover_orphaned(vm_id, status)
                emit_args = (name, 'recover', '已安全回收孤儿虚拟机进程并清理临时目录')
            elif act == 'open-vnc':
                self._verify_gvproxy_listening(vm_id, status, vnc_port)
                if not status.get('vnc_ready'):
                    raise DebianControllerError('桌面服务仍在启动，请稍后再试', 'vnc_not_ready', 409)
                viewer = _tigervnc_viewer()
                if viewer is None:
                    raise DebianControllerError(
                        '打开桌面需要 TigerVNC。请安装 TigerVNC.app 到“应用程序”，然后再点「打开桌面」。',
                        'viewer_missing', 409,
                    )
                try:
                    password = dreg.read_vnc_password(self.state_dir, vm_id)
                except dreg.DebianRegistryError as exc:
                    raise DebianControllerError(str(exc), exc.code, exc.status) from None
                _open_tigervnc(viewer, vnc_port, password)
                emit_args = (name, 'open-vnc', '已启动 TigerVNC 桌面连接')
                result = {'ok': True, 'viewer': 'tigervnc', 'message': '已启动 TigerVNC，正在连接桌面'}
            elif act == 'copy-vnc-password':
                try:
                    password = dreg.read_vnc_password(self.state_dir, vm_id)
                except dreg.DebianRegistryError as exc:
                    raise DebianControllerError(str(exc), exc.code, exc.status) from None
                # Deliver directly to macOS clipboard via pbcopy stdin: never in argv, never in HTTP JSON!
                res = subprocess.run(
                    ['/usr/bin/pbcopy'],
                    input=password.encode('utf-8'),
                    capture_output=True, timeout=5, check=False,
                )
                if res.returncode != 0:
                    raise DebianControllerError('无法写入系统剪贴板', 'clipboard_failed', 500)
                result = {'ok': True, 'message': '已将此虚拟机的 VNC 密码复制到剪贴板，在屏幕共享窗口按 ⌘V 粘贴即可'}
        finally:
            with self.lock:
                self.operations.pop(name, None)

        if emit_args is not None:
            self._emit(*emit_args)
        if result is not None:
            return result
        raise DebianControllerError('未知操作')

    def _spawn_launcher(self, name: str, vm_id: str, network_mode: str, vnc_port: int) -> None:
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        # Validate launcher and prepare log file BEFORE writing starting reservation!
        launcher = registry.safe_path(self.source_dir / 'debian_launcher.py', must_exist=True)
        logs_dir = self.state_dir / 'logs'
        registry.private_dir(logs_dir)
        logfile = logs_dir / f'debian-{vm_id[:8]}-{datetime.now().strftime("%Y%m%d-%H%M%S")}-{uuid.uuid4().hex[:6]}.log'
        if logfile.is_symlink():
            raise DebianControllerError('启动日志路径异常', 'unsafe_log', 500)
        env = {
            'HOME': str(registry.HOME),
            'PATH': '/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin',
            'LANG': 'en_US.UTF-8',
            'PYTHONNOUSERSITE': '1',
            'PYTHONDONTWRITEBYTECODE': '1',
        }
        status_reservation = {
            'version': 1,
            'vm_id': vm_id,
            'state': 'starting',
            'network_mode': network_mode,
            'network_protected': True,
            'launcher_pid': None,
            'vm_pid': None,
            'gvproxy_pid': None,
            'vnc_port': vnc_port,
            'vnc_ready': False,
            'started_unix': time.time(),
            'active_shares': [],
            'packet_stats': {},
        }
        try:
            with logfile.open('x', encoding='utf-8') as log:
                os.chmod(logfile, 0o600)
                # Write starting reservation right before Popen so _live_state never reports stopped during startup window!
                registry.write_private(vdir / 'status.json', status_reservation)
                proc = subprocess.Popen(
                    [sys.executable, '-B', str(launcher),
                     '--state-dir', str(self.state_dir),
                     '--source-dir', str(self.source_dir),
                     '--vm-id', vm_id,
                     '--network-mode', network_mode],
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    env=env,
                    cwd=str(self.source_dir),
                    start_new_session=True,
                    close_fds=True,
                )
            _reap_process(proc)
        except OSError as exc:
            try:
                registry.write_private(vdir / 'status.json', {
                    **status_reservation,
                    'state': 'failed',
                    'error_type': type(exc).__name__,
                    'ended_unix': time.time(),
                })
            except (ValueError, OSError):
                pass
            raise DebianControllerError('无法启动 Debian 虚拟机进程', 'spawn_failed', 500) from None
