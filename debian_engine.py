"""High-level controller facade for the native Debian 13 ARM64 VZ engine.

Enforces fail-closed live state detection (run.lock + launcher PID + GoldDebianVM PID),
pre-spawn status reservations, zero-argv VNC opening + clipboard copy via pbcopy stdin,
and strict gvproxy verification. No import side effects.
"""
from __future__ import annotations

from datetime import datetime, timezone
import errno
import os
from pathlib import Path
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


def _tigervnc_viewer() -> Path | None:
    for apps in (Path('/Applications'), Path.home() / 'Applications'):
        viewer = apps / 'TigerVNC.app/Contents/MacOS/vncviewer'
        if viewer.is_file() and os.access(viewer, os.X_OK):
            return viewer
    return None


def _open_tigervnc(viewer: Path, port: int, password: str) -> None:
    # TigerVNC's PasswordFile format is one obfuscated eight-byte DES block.
    # Pass it through an anonymous pipe, never a disk file, clipboard or argv.
    encoder = (
        "c = OpenSSL::Cipher.new('des-ecb'); c.encrypt; c.padding = 0; "
        "c.key = ['e84ad660c4721ae0'].pack('H*'); "
        "STDOUT.binmode.write(c.update(STDIN.binmode.read) + c.final)"
    )
    try:
        block = subprocess.run(
            ['/usr/bin/ruby', '-ropenssl', '-e', encoder],
            input=password.encode('ascii')[:8].ljust(8, b'\0'), capture_output=True,
            timeout=5, check=True,
        ).stdout
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as reader:
            with os.fdopen(write_fd, 'wb') as writer:
                writer.write(block)
            proc = subprocess.Popen(
                [str(viewer), '-Shared', '-PasswordFile', '/dev/stdin', f'127.0.0.1::{port}'],
                stdin=reader, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        threading.Thread(target=proc.wait, daemon=True).start()
    except (OSError, subprocess.SubprocessError) as exc:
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

    def _gvproxy_alive(self, status: dict) -> int | None:
        return self._pid_matches(
            status.get('gvproxy_pid'),
            lambda argv: any(Path(a).name in ('gvproxy', 'gvproxy-darwin') for a in argv),
        )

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

        # Fail closed whenever run.lock is held or helper orphan is alive!
        if locked or v_kind == 'match':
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
                vm_state, status, _ = self._live_state(vm_id)
                logical_gib, allocated_mib = dreg.disk_usage_mib(self.state_dir, vm_id)
                shares = dreg.read_debian_shares_for_ui(self.state_dir, vm_id)
                vpn_summary = dreg.read_vpn_summary(self.state_dir, vm_id)
                is_active = vm_state in ('starting', 'running', 'stopping')
                active_shares = status.get('active_shares', []) if is_active else []
                pkt = status.get('packet_stats') if isinstance(status.get('packet_stats'), dict) else {}
                last_err = self.errors.get(name)
                if not last_err and status.get('state') in ('failed', 'failed-closed'):
                    last_err = f'上次启动或运行异常退出（{status.get("error_type") or "unknown"}）'
                elif vm_state == 'unknown':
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

    def _builder_alive(self, job: dict) -> bool:
        pid = job.get('pid')
        jid = job.get('job_id')
        if type(pid) is not int or pid <= 1 or type(jid) is not str:
            return False
        return self._pid_matches(
            pid,
            lambda argv: (
                any(Path(a).name == 'debian_builder.py' for a in argv)
                and any(argv[i:i + 2] == ['--job-id', jid] for i in range(len(argv) - 1))
            ),
        ) is not None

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
        allowed = {'disk_gib', 'proxy_port', 'staged_tar'}
        if type(payload) is not dict or set(payload) - allowed:
            raise DebianControllerError('构建母镜像请求格式错误')
        disk_gib = payload.get('disk_gib', 16)
        if type(disk_gib) is not int or not 12 <= disk_gib <= 64:
            raise DebianControllerError('母镜像磁盘容量必须是 12 到 64 GiB 之间的整数')
        proxy_port = payload.get('proxy_port')
        if proxy_port is not None and (type(proxy_port) is not int or not 1024 <= proxy_port <= 65535):
            raise DebianControllerError('本机回环代理端口必须是 1024 到 65535 之间的整数')
        staged_tar = payload.get('staged_tar')
        if staged_tar is not None:
            if type(staged_tar) is not str:
                raise DebianControllerError('本地 Debian 镜像路径格式无效')
            try:
                registry.safe_path(Path(staged_tar), must_exist=True)
            except ValueError as exc:
                raise DebianControllerError(str(exc), 'invalid_staged_tar', 400) from None

        with self.lock:
            current = self.golden_build_status()
            if current and current.get('active'):
                raise DebianControllerError('已有 Debian 13 母镜像正在构建中，请等待当前任务完成', 'busy', 409)

            job_id = uuid.uuid4().hex
            status_path = self._golden_build_path()
            registry.private_dir(artifacts.debian_root(self.state_dir))
            logs_dir = self.state_dir / 'logs'
            registry.private_dir(logs_dir)
            logfile = logs_dir / f'debian-golden-{job_id[:8]}.log'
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
            if staged_tar is not None:
                argv.extend(['--debian-tar-xz', staged_tar])

            env = {
                'HOME': str(registry.HOME),
                'PATH': '/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin',
                'LANG': 'en_US.UTF-8',
                'PYTHONNOUSERSITE': '1',
                'PYTHONDONTWRITEBYTECODE': '1',
            }

            # Write queued record BEFORE spawning worker so parent NEVER overwrites worker's terminal failure!
            now_iso = datetime.now(timezone.utc).isoformat()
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
            registry.write_private(status_path, job)
            try:
                with logfile.open('x', encoding='utf-8') as log:
                    os.chmod(logfile, 0o600)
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
            except OSError as exc:
                registry.write_private(status_path, {
                    **job,
                    'phase': 'failed',
                    'progress': 0,
                    'message': '无法启动母镜像构建进程',
                    'updated_at': datetime.now(timezone.utc).isoformat(),
                    'error': type(exc).__name__,
                })
                raise DebianControllerError('无法启动母镜像构建进程', 'build_spawn_failed', 500) from None

            self._emit('debian-golden', 'build', '已启动从零构建 Debian 13 + Claude Desktop 母镜像任务')
            return {'ok': True, 'job': {**job, 'pid': proc.pid, 'active': True}}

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
                meta = artifacts.import_golden_template(
                    self.state_dir,
                    Path(disk_path),
                    Path(efi_path),
                    label=str(payload.get('label') or 'Debian 13 ARM64 + Claude Desktop + Chromium'),
                )
                artifacts.ensure_helper_binary(self.source_dir, artifacts.debian_root(self.state_dir) / 'bin')
            except (artifacts.DebianArtifactError, ValueError, OSError) as exc:
                code = getattr(exc, 'code', 'golden_import_failed')
                raise DebianControllerError(str(exc), code, 400) from None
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
            try:
                artifacts.ensure_helper_binary(self.source_dir, artifacts.debian_root(self.state_dir) / 'bin')
                artifacts.ensure_debian_gvproxy(self.state_dir, allow_download=allow_dl_gvproxy)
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
            self._emit('debian-golden', 'prepare', '已编译签名 GoldDebianVM、验签 Red Hat gvproxy 并校验 Mihomo')
            return {'ok': True, 'engine': artifacts.golden_status(self.state_dir, source_dir=self.source_dir)}

        raise DebianControllerError('不支持的母镜像准备模式（仅支持 import 或 ensure-tools）')

    def create_vm(self, payload: dict, *, existing_other_names: set[str] | None = None) -> dict:
        allowed = {'name', 'cpus', 'memory_gib', 'vpn_configuration_id'}
        if type(payload) is not dict or set(payload) - allowed:
            raise DebianControllerError('新建 Debian VM 请求格式错误')
        name = payload.get('name')
        cpus = payload.get('cpus', 4)
        memory_gib = payload.get('memory_gib', 4)
        vpn_id = payload.get('vpn_configuration_id')
        if vpn_id is not None and type(vpn_id) is not str:
            raise DebianControllerError('VPN 配置票据格式无效')
        try:
            created = dreg.create_debian_vm(
                self.state_dir,
                name=name,
                cpus=cpus,
                memory_gib=memory_gib,
                vpn_configuration_id=vpn_id,
                existing_other_names=existing_other_names,
            )
        except dreg.DebianRegistryError as exc:
            raise DebianControllerError(str(exc), exc.code, exc.status) from None
        self._emit(name, 'create', f'已秒级克隆新建 Debian 13 虚拟机（{cpus} vCPU / {memory_gib} GiB）')
        return {'ok': True, 'vm': created}

    def bind_vpn(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) != {'vpn_configuration_id'} or type(payload['vpn_configuration_id']) is not str:
            raise DebianControllerError('绑定 VPN 节点请求格式错误')
        with self.lock:
            entry = self._require_entry(name)
            vm_state, _, _ = self._live_state(entry['vm_id'])
            if vm_state != 'stopped':
                raise DebianControllerError('修改独立 VPN 节点前请先确保虚拟机已完全关机', 'wrong_state', 409)
            try:
                res = dreg.bind_debian_vpn(self.state_dir, name, payload['vpn_configuration_id'])
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            self._emit(name, 'vpn', '已原子绑定独立 VPN 节点与数据包硬锁策略（下次启动生效）')
            return res

    def save_shares(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) - {'shares', 'acknowledge_write'}:
            raise DebianControllerError('共享目录请求格式错误')
        with self.lock:
            entry = self._require_entry(name)
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后保存', 'busy', 409)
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
                    '删除前请先正常关机；运行中、关机中或状态异常的 VM 禁止删除',
                    'wrong_state',
                    409,
                )
            try:
                res = dreg.delete_debian_vm(
                    self.state_dir,
                    name,
                    confirm_name=payload['confirm_name'],
                    acknowledge_erase=payload['acknowledge_erase'],
                )
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            self.errors.pop(name, None)
            self._emit(name, 'delete', '已永久删除 Debian 虚拟机及其虚拟磁盘')
            return res

    def _require_entry(self, name: str) -> dict:
        reg = dreg.load_debian_registry(self.state_dir)
        entry = reg['vms'].get(name)
        if entry is None:
            raise DebianControllerError('未知 Debian 虚拟机', 'unknown_vm', 404)
        return entry

    def _verify_gvproxy_listening(self, status: dict, vnc_port: int) -> None:
        gv_pid = self._gvproxy_alive(status)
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

    def action(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) - {'action', 'confirm_name', 'network_mode'}:
            raise DebianControllerError('操作请求格式错误')
        act = payload.get('action')
        if act not in ('start', 'shutdown', 'force-stop', 'open-vnc', 'copy-vnc-password', 'reveal-vnc-password'):
            raise DebianControllerError('不支持此 Debian VM 操作')
        if act == 'force-stop' and payload.get('confirm_name') != name:
            raise DebianControllerError('强制停止需要在对话框中确认虚拟机名称', 'confirmation_required', 400)

        with self.lock:
            entry = self._require_entry(name)
            vm_id = entry['vm_id']
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)
            vm_state, status, pid = self._live_state(vm_id)

            if act == 'start':
                if vm_state in ('starting', 'running', 'stopping'):
                    return {'ok': True, 'message': '此 Debian VM 已在运行或过渡状态中'}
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

                gstatus = artifacts.golden_status(self.state_dir, source_dir=self.source_dir)
                if not gstatus['gvproxy_ready']:
                    raise DebianControllerError('缺少经 Red Hat 签名的 gvproxy 网络后端，请先点击「准备引擎与 Mihomo」', 'gvproxy_missing', 409)
                if mode == 'protected' and not gstatus['mihomo_ready']:
                    raise DebianControllerError('缺少已校验的 Linux ARM64 Mihomo 核心，请先在准备工具中下载校验', 'mihomo_missing', 409)

                self._spawn_launcher(name, vm_id, mode, entry['vnc_port'])
                msg = ('正在启动受保护 Debian 13 虚拟机（独立 Mihomo + DebianPacketPolicy 硬锁出口）'
                       if mode == 'protected'
                       else '正在以纯离线沙箱模式启动 Debian 13 虚拟机（无外网出口）')
                self._emit(name, 'start', msg)
                return {'ok': True, 'message': msg, 'network_mode': mode}

            if act == 'shutdown':
                if vm_state not in ('running', 'stopping') or pid is None:
                    raise DebianControllerError('此 VM 未在运行中', 'wrong_state', 409)
                os.kill(pid, signal.SIGUSR2)
                self._emit(name, 'shutdown', '已发送 ACPI 正常关机请求（不会自动强停）')
                return {'ok': True, 'message': '已请求 Debian 正常关机；如长时间未响应请手动选择强制停止'}

            if act == 'force-stop':
                if vm_state not in ('starting', 'running', 'stopping') or pid is None:
                    raise DebianControllerError('此 VM 未在运行中', 'wrong_state', 409)
                os.kill(pid, signal.SIGTERM)
                self._emit(name, 'force-stop', '已发送强制停止信号（用户明确确认）')
                return {'ok': True, 'message': '正在强制停止 Debian 虚拟机'}

            if act == 'open-vnc':
                if vm_state != 'running':
                    raise DebianControllerError('请先启动虚拟机再打开桌面窗口', 'wrong_state', 409)
                vnc_port = int(entry['vnc_port'])
                self._verify_gvproxy_listening(status, vnc_port)
                if not status.get('vnc_ready'):
                    raise DebianControllerError('桌面服务仍在启动，请稍后再试', 'vnc_not_ready', 409)
                viewer = _tigervnc_viewer()
                if viewer is None:
                    raise DebianControllerError(
                        '打开桌面需要 TigerVNC。请安装 TigerVNC.app 到“应用程序”，然后再点「打开桌面」。',
                        'viewer_missing', 409,
                    )
                _open_tigervnc(viewer, vnc_port, dreg.read_vnc_password(self.state_dir, vm_id))
                self._emit(name, 'open-vnc', '已启动 TigerVNC 桌面连接')
                return {'ok': True, 'viewer': 'tigervnc', 'message': '已启动 TigerVNC，正在连接桌面'}

            if act == 'copy-vnc-password':
                if vm_state == 'unknown':
                    raise DebianControllerError('虚拟机状态异常，暂时无法复制桌面密码', 'wrong_state', 409)
                password = dreg.read_vnc_password(self.state_dir, vm_id)
                # Deliver directly to macOS clipboard via pbcopy stdin: never in argv, never in HTTP JSON!
                res = subprocess.run(
                    ['/usr/bin/pbcopy'],
                    input=password.encode('utf-8'),
                    capture_output=True, timeout=5, check=False,
                )
                if res.returncode != 0:
                    raise DebianControllerError('无法写入系统剪贴板', 'clipboard_failed', 500)
                return {'ok': True, 'message': '已将此虚拟机的 VNC 密码复制到剪贴板，在屏幕共享窗口按 ⌘V 粘贴即可'}

            if act == 'reveal-vnc-password':
                if vm_state == 'unknown':
                    raise DebianControllerError('虚拟机状态异常，暂时无法查看桌面密码', 'wrong_state', 409)
                password = dreg.read_vnc_password(self.state_dir, vm_id)
                return {'ok': True, 'password': password}

        raise DebianControllerError('未知操作')

    def _spawn_launcher(self, name: str, vm_id: str, network_mode: str, vnc_port: int) -> None:
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        # Write starting reservation BEFORE Popen so _live_state never reports stopped during startup window!
        registry.write_private(vdir / 'status.json', {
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
        })
        logs_dir = self.state_dir / 'logs'
        registry.private_dir(logs_dir)
        logfile = logs_dir / f'debian-{vm_id[:8]}-{datetime.now().strftime("%Y%m%d-%H%M%S")}.log'
        if logfile.is_symlink():
            raise DebianControllerError('启动日志路径异常', 'unsafe_log', 500)
        launcher = registry.safe_path(self.source_dir / 'debian_launcher.py', must_exist=True)
        env = {
            'HOME': str(registry.HOME),
            'PATH': '/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin',
            'LANG': 'en_US.UTF-8',
            'PYTHONNOUSERSITE': '1',
            'PYTHONDONTWRITEBYTECODE': '1',
        }
        with logfile.open('x', encoding='utf-8') as log:
            os.chmod(logfile, 0o600)
            subprocess.Popen(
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
