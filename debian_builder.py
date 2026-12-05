#!/usr/bin/env python3
"""Reproducible builder for the Gold Debian 13 ARM64 + Claude Desktop golden template.

Downloads (or verifies a locally staged) official Debian 13 genericcloud ARM64 image,
installs Openbox + TigerVNC + tigervnc-tools + Chromium + tint2 + lxterminal + Noto CJK
+ official Anthropic signed APT claude-desktop + Claude Code CLI inside an isolated VZ boot,
verifies clean guest poweroff (exit code 0) + post-sync BUILD_OK, and atomically publishes
the new immutable generation to STATE_DIR/debian/golden/.

No import side effects; never touches ~/.tart/vms or host credentials.
"""
from __future__ import annotations

import argparse
import base64
from collections import deque
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import http.client
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse

import debian_artifacts as artifacts
import debian_policy
import managed_registry as registry

GUEST_MAC = '52:54:00:12:34:5e'
DEFAULT_BUILD_TIMEOUT_SECONDS = 1800
MIN_BUILD_TIMEOUT_SECONDS = 300
MAX_BUILD_TIMEOUT_SECONDS = 7200
MAX_PRESERVED_LOG_BYTES = 1024 * 1024
_SPARSE_CHUNK_SIZE = 64 * 1024
_ZERO_CHUNK = b'\x00' * _SPARSE_CHUNK_SIZE
_MAX_FRAMES_PER_POLL = 64
_PREFLIGHT_HOSTS = ('deb.debian.org', 'security.debian.org', 'downloads.claude.ai', 'claude.ai')
_NETWORK_BLOCK_ABORT_SECONDS = 90.0
_STALL_ABORT_SECONDS = 360.0
_PROXY_PREFLIGHT_TIMEOUT_SECONDS = 5.0
_MIRROR_CONNECT_TIMEOUT_SECONDS = 30
_OFFICIAL_CONNECT_TIMEOUT_SECONDS = 60
_MIRROR_MIN_RATE_BYTES = 256 * 1024
_MIRROR_SLOW_WINDOW_SECONDS = 60.0
_FALLBACK_ARTIFACT_ERROR_CODES = frozenset({
    'disallowed_redirect',
    'debian_size_exceeded',
    'debian_digest_mismatch',
    'debian_short_read',
    'debian_mirror_slow',
    'debian_bad_response',
})


BUILD_STEPS = {
    'STEP=gui_deps': (55, '正在准备桌面和 Chromium'),
    'STEP=claude_desktop': (75, '正在准备 Claude Desktop 签名密钥和软件包'),
    'STEP=claude_cli': (88, '正在安装 Claude Code CLI 并清理缓存'),
}


def _guest_marker(path: Path) -> str:
    # The guest controls this directory. Only read small regular files.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ''
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ''
        return os.read(fd, 128).decode('ascii', errors='replace').strip()
    except OSError:
        return ''
    finally:
        os.close(fd)


def _safe_regular_size(path: Path) -> int:
    try:
        st = path.lstat()
    except OSError:
        return -1
    return st.st_size if stat.S_ISREG(st.st_mode) else -1


def _preflight_proxy_port(proxy_port: int, *, timeout: float = _PROXY_PREFLIGHT_TIMEOUT_SECONDS) -> None:
    """Verify the host loopback proxy accepts HTTP CONNECT before booting the builder VM."""
    if type(proxy_port) is not int or not 1024 <= proxy_port <= 65535:
        raise artifacts.DebianArtifactError('invalid_proxy_port', '下载代理端口必须是 1024 到 65535 之间的整数')
    sock = None
    try:
        sock = socket.create_connection(('127.0.0.1', proxy_port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(b'CONNECT deb.debian.org:443 HTTP/1.1\r\nHost: deb.debian.org:443\r\n\r\n')
        data = b''
        while b'\r\n' not in data and len(data) < 512:
            chunk = sock.recv(512 - len(data))
            if not chunk:
                break
            data += chunk
        first_line = data.split(b'\r\n', 1)[0]
        if not re.match(rb'^HTTP/1\.[01]\s+200\b', first_line):
            raise artifacts.DebianArtifactError(
                'proxy_preflight_failed',
                f'无法通过本机 HTTP 代理 127.0.0.1:{proxy_port} 连接软件源，请确认代理软件已开启且填写的是 HTTP/混合端口（不是 SOCKS 端口）',
            )
    except artifacts.DebianArtifactError:
        raise
    except OSError:
        raise artifacts.DebianArtifactError(
            'proxy_preflight_failed',
            f'无法连接本机 HTTP 代理 127.0.0.1:{proxy_port}，请确认代理软件已开启并监听 127.0.0.1:{proxy_port}',
        ) from None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _host_resolves_public_ipv4(host: str, *, timeout: float = 5.0) -> bool:
    """Return True iff host resolves >=1 IPv4 A record and all are public unicast within timeout."""
    result: dict[str, object] = {'ok': False}

    def _lookup() -> None:
        try:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
            ips = {info[4][0] for info in infos}
            if not ips:
                return
            for ip in ips:
                if not debian_policy._is_public_unicast_ipv4(socket.inet_aton(ip)):
                    return
            result['ok'] = True
        except OSError:
            return

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return bool(result['ok'])


def _preflight_build_network(*, proxy_port: int | None, mirror: str = 'official') -> bool:
    """Fail fast before booting VM on invalid proxy port or host Fake-IP DNS without proxy_port.

    Returns a best-effort host hint indicating whether the selected non-official APT mirror
    currently resolves to public IPv4 (guest still re-verifies with getent ahostsv4).
    """
    mirror_key = artifacts.validate_debian_mirror(mirror)
    if proxy_port is not None:
        _preflight_proxy_port(proxy_port)
        if mirror_key != 'official':
            return _host_resolves_public_ipv4(artifacts.DEBIAN_MIRRORS[mirror_key].apt_host)
        return False
    hosts = list(_PREFLIGHT_HOSTS)
    if mirror_key != 'official':
        mirror_host = artifacts.DEBIAN_MIRRORS[mirror_key].apt_host
        if mirror_host not in hosts:
            hosts.append(mirror_host)
    for host in hosts:
        try:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            continue
        for info in infos:
            ip = info[4][0]
            try:
                raw = socket.inet_aton(ip)
            except OSError:
                continue
            if not debian_policy._is_public_unicast_ipv4(raw):
                raise artifacts.DebianArtifactError(
                    'fake_ip_dns_detected',
                    '检测到本机代理/TUN 使用了 Fake-IP 或非公网 DNS 解析，未填代理端口时构建虚拟机无法直连；请点击「重新准备」并在「下载时用的本机代理端口」填入代理软件的 HTTP 端口（如 7897 / 7890）后重试',
                )
    return False


def _format_build_diagnostics(
    base_message: str,
    *,
    last_step: str,
    avg_rate_mib: float,
    packet_stats: dict | None,
    job_id: str,
    proxy_port: int | None,
) -> str:
    details: list[str] = []
    if last_step:
        details.append(f'最后阶段：{last_step}')
    details.append(f'近期平均接收 {avg_rate_mib:.2f} MiB/s')
    counters = (packet_stats or {}).get('counters') or {}
    drops = [
        f'{k.removeprefix("drop.")}={counters[k]}'
        for k in ('drop.non_public_ip', 'drop.flow_cache_full', 'drop.tcp_unexpected_syn')
        if counters.get(k)
    ]
    if drops:
        details.append('策略丢包：' + ', '.join(drops))
    safe_job = ''.join(c for c in str(job_id)[:24] if c.isalnum() or c in '-_') or 'build'
    details.append(f'日志：logs/debian-golden-{safe_job}-*')
    hint = '建议在准备弹窗中填写本机代理软件的 HTTP 端口（如 7897 / 7890）后重试。' if proxy_port is None else '请检查本机代理节点连通性或切换更快节点后重试。'
    return f'{base_message}（{"；".join(details)}）。{hint}'


def _guest_failure(path: Path) -> artifacts.DebianArtifactError:
    fields = _guest_marker(path).split()
    stages = {'setup': '初始化', 'gui_deps': '桌面依赖安装', 'signing_key': 'Anthropic 签名密钥下载或校验',
              'claude_desktop': 'Claude Desktop 软件包安装', 'claude_cli': 'Claude Code CLI 安装及收尾'}
    stage = stages.get(fields[0], '环境准备') if fields else '环境准备'
    code = fields[1] if len(fields) == 2 and fields[1].isascii() and fields[1].isdigit() else '未知'
    return artifacts.DebianArtifactError('golden_build_failed', f'{stage}失败（退出码 {code}）')


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_timeout_seconds() -> float:
    raw = os.environ.get('GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS', '').strip()
    if not raw:
        return float(DEFAULT_BUILD_TIMEOUT_SECONDS)
    try:
        val = int(raw)
    except ValueError:
        return float(DEFAULT_BUILD_TIMEOUT_SECONDS)
    return float(max(MIN_BUILD_TIMEOUT_SECONDS, min(MAX_BUILD_TIMEOUT_SECONDS, val)))


def _acquire_build_lock(state_dir: Path) -> int:
    root = artifacts.debian_root(state_dir)
    registry.private_dir(root)
    lock_path = root / 'build.lock'
    if lock_path.is_symlink():
        raise artifacts.DebianArtifactError('unsafe_build_lock', '构建锁路径异常')
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise artifacts.DebianArtifactError('build_in_progress', '已有 Debian 13 母镜像构建任务正在执行') from None
    return fd


def _cleanup_stale_builder_dirs(work_base: Path, *, exclude: Path | None = None) -> int:
    """Remove unlocked leftover gold-deb-builder-* workdirs under debian/tmp."""
    removed = 0
    if not work_base.is_dir() or work_base.is_symlink():
        return 0
    uid = os.getuid()
    for entry in sorted(work_base.glob('gold-deb-builder-*')):
        if exclude is not None and entry == exclude:
            continue
        try:
            info = entry.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid:
            continue
        dir_lock = entry / 'build.lock'
        if dir_lock.exists() and not dir_lock.is_symlink():
            try:
                lfd = os.open(str(dir_lock), os.O_RDWR | os.O_NOFOLLOW)
            except OSError:
                continue
            try:
                try:
                    fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                fcntl.flock(lfd, fcntl.LOCK_UN)
            finally:
                os.close(lfd)
        shutil.rmtree(entry, ignore_errors=True)
        removed += 1
    return removed


def _preserve_failure_logs(state_dir: Path, work: Path, gvm_out: Path, job_id: str) -> list[Path]:
    """Copy up to 1 MiB (tail) of build/serial/gvproxy logs to STATE_DIR/logs with 0600 perms."""
    logs_dir = Path(state_dir) / 'logs'
    registry.private_dir(logs_dir)
    safe_job = ''.join(c for c in str(job_id)[:24] if c.isalnum() or c in '-_') or 'build'
    sources = [
        ('build.log', gvm_out / 'build.log'),
        ('serial.log', work / 'serial.log'),
        ('gvproxy.log', work / 'gvproxy.log'),
    ]
    saved: list[Path] = []
    for label, src in sources:
        if not src.exists():
            continue
        try:
            sfd = os.open(str(src), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        try:
            st = os.fstat(sfd)
            if not stat.S_ISREG(st.st_mode):
                continue
            size = st.st_size
            if size > MAX_PRESERVED_LOG_BYTES:
                os.lseek(sfd, size - MAX_PRESERVED_LOG_BYTES, os.SEEK_SET)
            chunks: list[bytes] = []
            remaining = MAX_PRESERVED_LOG_BYTES
            while remaining > 0:
                buf = os.read(sfd, min(65536, remaining))
                if not buf:
                    break
                chunks.append(buf)
                remaining -= len(buf)
            data = b''.join(chunks)
        finally:
            os.close(sfd)

        dst = logs_dir / f'debian-golden-{safe_job}-{label}'
        if dst.is_symlink():
            continue
        dfd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(dfd, 0o600)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(dfd, view[written:])
                if n <= 0:
                    break
                written += n
        finally:
            os.close(dfd)
        saved.append(dst)
    return saved


def _extract_sparse_disk_raw(
    tar_path: Path,
    dst_path: Path,
    *,
    disk_gib: int,
    cancel_check=None,
) -> None:
    """Single-pass streaming tar.xz extraction of disk.raw skipping all-zero chunks."""
    target_bytes = disk_gib * (1024 ** 3)
    found = False
    with tarfile.open(tar_path, 'r:xz') as tf:
        for member in tf:
            if callable(cancel_check) and cancel_check():
                raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
            if member.name == 'disk.raw' or member.name.endswith('/disk.raw'):
                if not member.isfile():
                    raise artifacts.DebianArtifactError('invalid_disk_raw', 'Debian 镜像归档中的 disk.raw 不是普通文件')
                src = tf.extractfile(member)
                if src is None:
                    raise artifacts.DebianArtifactError('invalid_disk_raw', '无法读取 Debian 镜像归档中的 disk.raw')
                with src, dst_path.open('wb') as dst:
                    offset = 0
                    while True:
                        if callable(cancel_check) and cancel_check():
                            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                        chunk = src.read(_SPARSE_CHUNK_SIZE)
                        if not chunk:
                            break
                        is_zero = (
                            chunk == _ZERO_CHUNK
                            if len(chunk) == _SPARSE_CHUNK_SIZE
                            else not any(chunk)
                        )
                        if is_zero:
                            offset += len(chunk)
                        else:
                            dst.seek(offset)
                            dst.write(chunk)
                            offset += len(chunk)
                    dst.truncate(max(offset, target_bytes))
                found = True
                break
    if not found:
        raise artifacts.DebianArtifactError('missing_disk_raw', 'Debian 镜像归档中未找到 disk.raw')


def _report_progress(
    status_file: Path | None,
    *,
    job_id: str,
    phase: str,
    progress: int,
    message: str,
    started_at: str,
    error: str | None = None,
    packet_stats: dict | None = None,
) -> None:
    if status_file is None:
        return
    payload = {
        'version': 1,
        'job_id': job_id,
        'pid': os.getpid(),
        'phase': phase,
        'progress': max(0, min(100, int(progress))),
        'message': message,
        'started_at': started_at,
        'updated_at': _now_iso(),
        'error': error,
    }
    if packet_stats is not None:
        payload['packet_stats'] = packet_stats
    registry.write_private(status_file, payload)


def _short_download_error(exc: Exception) -> str:
    if isinstance(exc, artifacts.DebianArtifactError):
        return exc.code
    code = getattr(exc, 'code', None)
    if isinstance(code, int):
        return f'http_{code}'
    reason = getattr(exc, 'reason', None)
    if isinstance(exc, (TimeoutError, socket.timeout)) or isinstance(reason, (TimeoutError, socket.timeout)):
        return 'timeout'
    if isinstance(exc, ssl.SSLError) or isinstance(reason, ssl.SSLError):
        return 'tls'
    return type(exc).__name__


def ensure_debian_base_tar(
    state_dir: Path,
    *,
    staged_tar: Path | None = None,
    proxy_port: int | None = None,
    mirror: str = 'official',
    progress_cb=None,
    cancel_check=None,
    return_source: bool = False,
) -> Path | tuple[Path, str]:
    mirror_key = artifacts.validate_debian_mirror(mirror)
    cdir = artifacts.cache_dir(state_dir)
    registry.private_dir(artifacts.debian_root(state_dir))
    registry.private_dir(cdir)
    target = cdir / artifacts.DEBIAN_13_IMAGE.filename
    if callable(cancel_check) and cancel_check():
        raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
    if staged_tar is not None:
        try:
            copied = artifacts.copy_staged_verified(staged_tar, cdir, artifacts.DEBIAN_13_IMAGE)
            return (copied, 'staged') if return_source else copied
        except artifacts.DebianArtifactError as exc:
            raise artifacts.DebianArtifactError('debian_digest_mismatch', str(exc)) from None

    if target.is_file() and not target.is_symlink():
        if target.stat().st_size == artifacts.DEBIAN_13_IMAGE.size_bytes and artifacts.sha256_file(target) == artifacts.DEBIAN_13_IMAGE.sha256:
            if callable(progress_cb):
                progress_cb('downloading_debian', 37, '已命中本地缓存且 SHA-256 校验通过的 Debian 13 官方镜像')
            return (target, 'cache') if return_source else target

    candidates = artifacts.debian_cloud_image_candidates(mirror_key)
    failures: list[str] = []
    for idx, (source_key, candidate) in enumerate(candidates):
        has_fallback = idx + 1 < len(candidates)
        if callable(cancel_check) and cancel_check():
            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
        source_label = '官方源' if source_key == 'official' else artifacts.DEBIAN_MIRRORS[source_key].label
        req_timeout = _OFFICIAL_CONNECT_TIMEOUT_SECONDS if source_key == 'official' else _MIRROR_CONNECT_TIMEOUT_SECONDS
        fd, tmp_name = tempfile.mkstemp(prefix='.debian13-', suffix='.tar.xz.part', dir=str(cdir))
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            with artifacts.pinned_urlopen(candidate, timeout=req_timeout, proxy_port=proxy_port) as resp, tmp_path.open('wb') as out:
                if callable(cancel_check) and cancel_check():
                    raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                status = getattr(resp, 'status', 200)
                if status is not None and status != 200:
                    raise artifacts.DebianArtifactError('debian_bad_response', f'镜像返回状态码 {status}')
                final_url = resp.geturl() if callable(getattr(resp, 'geturl', None)) else None
                if isinstance(final_url, str) and final_url:
                    parsed_final = urllib.parse.urlparse(final_url)
                    if parsed_final.scheme != 'https' or not artifacts._host_allowed(parsed_final.hostname or '', candidate.allowed_hosts):
                        raise artifacts.DebianArtifactError('disallowed_redirect', '下载重定向到未授权地址，已拒绝')
                headers = getattr(resp, 'headers', None)
                cl_raw = headers.get('Content-Length') if headers is not None and callable(getattr(headers, 'get', None)) else None
                if cl_raw is not None:
                    try:
                        cl_val = int(str(cl_raw).strip())
                    except ValueError:
                        raise artifacts.DebianArtifactError('debian_bad_response', '镜像返回的 Content-Length 无效') from None
                    if cl_val != candidate.size_bytes:
                        raise artifacts.DebianArtifactError('debian_bad_response', '镜像返回的体积与预期不一致')
                h = hashlib.sha256()
                total = 0
                now_init = time.monotonic()
                last_report = now_init
                last_total = 0
                slow_since: float | None = None
                slow_bytes = 0
                read_fn = getattr(resp, 'read1', None)
                if not callable(read_fn):
                    read_fn = resp.read
                while True:
                    if callable(cancel_check) and cancel_check():
                        raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                    chunk = read_fn(64 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > candidate.size_bytes:
                        raise artifacts.DebianArtifactError('debian_size_exceeded', 'Debian 镜像下载体积超出预期')
                    h.update(chunk)
                    try:
                        out.write(chunk)
                    except OSError as exc:
                        raise artifacts.DebianArtifactError('debian_disk_write_failed', f'写入本地缓存盘失败（{exc.errno or type(exc).__name__}）') from None
                    now = time.monotonic()
                    if has_fallback:
                        if slow_since is None:
                            slow_since = now_init
                        slow_bytes += len(chunk)
                        elapsed_slow = now - slow_since
                        if elapsed_slow >= _MIRROR_SLOW_WINDOW_SECONDS:
                            if slow_bytes / elapsed_slow < _MIRROR_MIN_RATE_BYTES:
                                raise artifacts.DebianArtifactError('debian_mirror_slow', f'{source_label}下载速率过低，切换回退源')
                            slow_since = now
                            slow_bytes = 0
                    if callable(progress_cb) and (now - last_report >= 1.5 or total == candidate.size_bytes):
                        fraction = min(1.0, total / candidate.size_bytes)
                        pct = 26 + int(11 * fraction)
                        speed = (total - last_total) / max(now - last_report, 0.001) / 1048576
                        mib = total / (1024 * 1024)
                        prefix = '正在下载官方 Debian 13 ARM64 镜像' if source_key == 'official' else f'正在经 {source_label} 下载 Debian 13 官方镜像（完成后校验 SHA-256）'
                        progress_cb('downloading_debian', pct, f'{prefix}（{fraction:.1%}，{mib:.1f} / {candidate.size_bytes / 1048576:.1f} MiB，{speed:.2f} MiB/s）')
                        last_report = now
                        last_total = total
                try:
                    out.flush()
                    os.fsync(out.fileno())
                except OSError as exc:
                    raise artifacts.DebianArtifactError('debian_disk_write_failed', f'刷盘保存本地缓存失败（{exc.errno or type(exc).__name__}）') from None
            if total < candidate.size_bytes:
                raise artifacts.DebianArtifactError('debian_short_read', 'Debian 13 镜像下载不完整（连接提前中断）')
            if total != candidate.size_bytes or h.hexdigest() != candidate.sha256:
                raise artifacts.DebianArtifactError('debian_digest_mismatch', 'Debian 13 官方镜像校验和不匹配')
            try:
                os.chmod(tmp_path, 0o600)
                os.replace(str(tmp_path), str(target))
            except OSError as exc:
                raise artifacts.DebianArtifactError('debian_disk_write_failed', f'保存 Debian 13 镜像缓存失败（{exc.errno or type(exc).__name__}）') from None
            return (target, source_key) if return_source else target
        except artifacts.DebianArtifactError as exc:
            if exc.code not in _FALLBACK_ARTIFACT_ERROR_CODES or not has_fallback:
                if len(candidates) > 1 and exc.code in _FALLBACK_ARTIFACT_ERROR_CODES:
                    failures.append(f'{source_key}:{_short_download_error(exc)}')
                    raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）') from None
                raise
            failures.append(f'{source_key}:{_short_download_error(exc)}')
            if callable(progress_cb):
                progress_cb('downloading_debian', 26, f'{source_label}下载失败（{_short_download_error(exc)}），改用官方源下载…')
        except (OSError, http.client.HTTPException) as exc:
            reason = _short_download_error(exc)
            failures.append(f'{source_key}:{reason}')
            if not has_fallback:
                if len(candidates) == 1:
                    raise
                raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）') from None
            if callable(progress_cb):
                progress_cb('downloading_debian', 26, f'{source_label}下载失败（{reason}），改用官方源下载…')
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
    raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）')


def _build_builder_script(
    *,
    proxy_port: int | None,
    mirror: str = 'official',
    mirror_direct: bool = False,
) -> str:
    mirror_key = artifacts.validate_debian_mirror(mirror)
    proxy_lines = ''
    if proxy_port:
        proxy_lines = (
            f'export http_proxy="http://192.168.127.254:{proxy_port}"\n'
            f'export https_proxy="http://192.168.127.254:{proxy_port}"\n'
            'export HTTP_PROXY="$http_proxy"\n'
            'export HTTPS_PROXY="$https_proxy"\n'
            'export no_proxy="127.0.0.1,localhost"\n'
            'export NO_PROXY="$no_proxy"\n'
        )
    gui_pkgs = (
        "  ca-certificates curl gnupg dbus-x11 xauth x11-xserver-utils \\\n"
        "  openbox tint2 lxterminal tigervnc-standalone-server tigervnc-tools \\\n"
        f"  {' '.join(artifacts.PINYIN_PACKAGES)} chromium xdg-utils fonts-liberation fonts-dejavu-core fonts-noto-cjk \\\n"
        "  libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libgbm1 libasound2t64 libgtk-3-0"
    )
    mirror_setup = ''
    mirror_restore = ''
    mirror_verify = ''
    gui_install_block = (
        'apt-get update -y\n'
        'install_packages --no-install-recommends \\\n'
        f'{gui_pkgs}'
    )
    if mirror_key != 'official':
        mirror_host = artifacts.DEBIAN_MIRRORS[mirror_key].apt_host
        all_mirror_hosts_re = '|'.join(
            spec.apt_host.replace('.', r'\.')
            for k, spec in artifacts.DEBIAN_MIRRORS.items()
            if k != 'official'
        )
        direct_block = ''
        if proxy_port and mirror_direct:
            direct_block = (
                f'MIRROR_IPS="$(getent ahostsv4 {mirror_host} 2>/dev/null | awk \'{{print $1}}\' | sort -u || true)"\n'
                'if [ -n "$MIRROR_IPS" ] && ! printf "%s\\n" "$MIRROR_IPS" | grep -qE '
                '\'^(0\\.|10\\.|127\\.|169\\.254\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.|100\\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\\.|198\\.1[89]\\.|22[4-9]\\.|23[0-9]\\.|24[0-9]\\.|25[0-5]\\.)\'; then\n'
                '  cat <<\'DIRECTCFG\' > /etc/apt/apt.conf.d/79gold-mirror-direct\n'
                f'Acquire::https::Proxy::{mirror_host} "DIRECT";\n'
                f'Acquire::http::Proxy::{mirror_host} "DIRECT";\n'
                'DIRECTCFG\n'
                'fi\n'
            )
        mirror_setup = (
            'MIRROR_ACTIVE=0\n'
            'restore_official_mirrors() {\n'
            '  if [ -f /root/.gold-apt-mirrors.orig/debian.list ]; then\n'
            '    cp -f /root/.gold-apt-mirrors.orig/debian.list /etc/apt/mirrors/debian.list\n'
            '  fi\n'
            '  if [ -f /root/.gold-apt-mirrors.orig/debian-security.list ]; then\n'
            '    cp -f /root/.gold-apt-mirrors.orig/debian-security.list /etc/apt/mirrors/debian-security.list\n'
            '  fi\n'
            '  rm -f /etc/apt/apt.conf.d/79gold-mirror-direct\n'
            '}\n'
            'if [ -f /etc/apt/mirrors/debian.list ] && [ -f /etc/apt/mirrors/debian-security.list ] && grep -q "mirror+file:/etc/apt/mirrors/debian.list" /etc/apt/sources.list.d/debian.sources 2>/dev/null; then\n'
            '  mkdir -p /root/.gold-apt-mirrors.orig\n'
            '  cp -a /etc/apt/mirrors/debian.list /root/.gold-apt-mirrors.orig/debian.list\n'
            '  cp -a /etc/apt/mirrors/debian-security.list /root/.gold-apt-mirrors.orig/debian-security.list\n'
            f"  printf 'https://{mirror_host}/debian\\tpriority:1\\nhttps://deb.debian.org/debian\\tpriority:2\\n' > /etc/apt/mirrors/debian.list\n"
            f"  printf 'https://{mirror_host}/debian-security\\tpriority:1\\nhttps://deb.debian.org/debian-security\\tpriority:2\\n' > /etc/apt/mirrors/debian-security.list\n"
            '  MIRROR_ACTIVE=1\n'
            f'{direct_block}'
            'else\n'
            '  echo "WARNING: /etc/apt/mirrors/*.list unavailable; continuing with official Debian mirrors" >&2\n'
            'fi\n\n'
        )
        gui_install_block = (
            'if [ "$MIRROR_ACTIVE" -eq 1 ]; then\n'
            '  if ! (apt-get -o Acquire::Retries=2 update -y && install_packages -o Acquire::Retries=2 --no-install-recommends \\\n'
            f'{gui_pkgs}); then\n'
            '    echo "Mirror APT failed, falling back to official Debian mirrors" >&2\n'
            '    restore_official_mirrors\n'
            '    dpkg --configure -a || true\n'
            '    rm -rf /var/lib/apt/lists/*\n'
            '    apt-get update -y\n'
            '    install_packages --no-install-recommends \\\n'
            f'{gui_pkgs}\n'
            '  fi\n'
            'else\n'
            '  apt-get update -y\n'
            '  install_packages --no-install-recommends \\\n'
            f'{gui_pkgs}\n'
            'fi'
        )
        mirror_restore = (
            'restore_official_mirrors\n'
            'if [ "$MIRROR_ACTIVE" -eq 1 ]; then\n'
            '  for _f in debian.list debian-security.list; do\n'
            '    if ! cmp -s "/root/.gold-apt-mirrors.orig/$_f" "/etc/apt/mirrors/$_f"; then\n'
            '      echo "ERROR: $_f not restored to official mirror" >&2\n'
            '      exit 1\n'
            '    fi\n'
            '  done\n'
            'fi\n'
            'rm -rf /root/.gold-apt-mirrors.orig\n'
        )
        mirror_verify = (
            f"if [ -e /etc/apt/apt.conf.d/79gold-mirror-direct ] || grep -rqE '{all_mirror_hosts_re}' /etc/apt/ || ( [ \"$MIRROR_ACTIVE\" -eq 1 ] && ( ! grep -q 'deb.debian.org' /etc/apt/mirrors/debian.list || ! grep -q 'deb.debian.org' /etc/apt/mirrors/debian-security.list ) ); then\n"
            '  echo "ERROR: apt mirror residue detected" >&2\n'
            '  exit 1\n'
            'fi\n'
        )
    return f"""#!/usr/bin/env bash
set -euo pipefail
stage=setup
trap 'rc=$?; set +e; if ((rc)); then echo "$stage $rc" > /mnt/gvm-out/failed.tmp 2>/dev/null && mv /mnt/gvm-out/failed.tmp /mnt/gvm-out/failed 2>/dev/null; sync; poweroff -ff 2>/dev/null || {{ echo 1 > /proc/sys/kernel/sysrq 2>/dev/null; echo o > /proc/sysrq-trigger 2>/dev/null; }}; fi' EXIT
mkdir -p /mnt/gvm-out
mount -t virtiofs gvm-out /mnt/gvm-out
exec > >(tee /mnt/gvm-out/build.log /dev/hvc0) 2>&1
export DEBIAN_FRONTEND=noninteractive
{proxy_lines}
systemctl stop --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
if [ -f /etc/apt/sources.list.d/debian.sources ]; then
  sed -i 's/^Types: deb deb-src$/Types: deb/' /etc/apt/sources.list.d/debian.sources
  sed -i 's/ trixie-backports//g' /etc/apt/sources.list.d/debian.sources
fi
cat <<'APTCFG' > /etc/apt/apt.conf.d/80gold-retries
Acquire::Retries "5";
Acquire::http::Timeout "30";
Acquire::https::Timeout "30";
Acquire::ForceIPv4 "true";
Acquire::Languages "none";
DPkg::Lock::Timeout "600";
APTCFG

install_packages() {{
  apt-get -o APT::Status-Fd=3 install -y "$@" 3> >(set +e; while IFS=: read -r kind pkg pct rest; do
    if [[ $kind == dlstatus || $kind == pmstatus ]]; then
      echo "$stage $kind $pct" > /mnt/gvm-out/apt.tmp 2>/dev/null && mv /mnt/gvm-out/apt.tmp /mnt/gvm-out/apt 2>/dev/null
    fi
  done)
}}

{mirror_setup}stage=gui_deps
echo "STEP=gui_deps" > /mnt/gvm-out/step.txt
{gui_install_block}

stage=signing_key
echo "STEP=claude_desktop" > /mnt/gvm-out/step.txt
mkdir -p /etc/apt/keyrings
curl --connect-timeout 15 --max-time 90 --retry 2 -fsSL https://downloads.claude.ai/claude-desktop/key.asc -o /tmp/anthropic.asc
# Enforce exact single primary key fingerprint matching pinned Anthropic signing key
PRIMARY_FPRS="$(gpg --show-keys --with-colons /tmp/anthropic.asc | awk -F: '/^pub:/ {{want=1; next}} want && /^fpr:/ {{print $10; want=0}}')"
if [ "$PRIMARY_FPRS" != "{artifacts.ANTHROPIC_APT_GPG_FPR}" ]; then
  echo "ERROR: Anthropic primary GPG fingerprint mismatch: $PRIMARY_FPRS"
  exit 1
fi
gpg --dearmor < /tmp/anthropic.asc > /etc/apt/keyrings/anthropic-claude.gpg
chmod 0644 /etc/apt/keyrings/anthropic-claude.gpg
rm -f /tmp/anthropic.asc

cat <<'REPO' > /etc/apt/sources.list.d/anthropic-claude.sources
Types: deb
URIs: https://downloads.claude.ai/claude-desktop/apt/stable
Suites: stable
Components: main
Architectures: arm64
Signed-By: /etc/apt/keyrings/anthropic-claude.gpg
REPO

stage=claude_desktop
apt-get update -y
install_packages claude-desktop

stage=claude_cli
echo "STEP=claude_cli" > /mnt/gvm-out/step.txt
id -u golduser >/dev/null 2>&1 || useradd -m -s /bin/bash golduser
cat <<'CURLRC' > /home/golduser/.curlrc
connect-timeout = 30
speed-limit = 10240
speed-time = 60
retry = 3
CURLRC
chown golduser:golduser /home/golduser/.curlrc
chmod 0600 /home/golduser/.curlrc
timeout 900 runuser -u golduser -- env http_proxy="${{http_proxy:-}}" https_proxy="${{https_proxy:-}}" HTTP_PROXY="${{HTTP_PROXY:-}}" HTTPS_PROXY="${{HTTPS_PROXY:-}}" no_proxy="${{no_proxy:-}}" NO_PROXY="${{NO_PROXY:-}}" bash -c 'curl -fsSL --connect-timeout 30 --max-time 300 https://claude.ai/install.sh | bash'
rm -f /home/golduser/.curlrc
su - golduser -c 'export PATH="$HOME/.local/bin:$PATH"; command -v claude >/dev/null'
command -v vncpasswd >/dev/null

cat <<'DESK' > /usr/share/applications/gold-browser.desktop
[Desktop Entry]
Name=Chromium (Gold VM)
Exec=/usr/local/bin/gold-browser %U
Terminal=false
Type=Application
Categories=Network;WebBrowser;
MimeType=text/html;text/xml;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;
DESK
update-desktop-database /usr/share/applications 2>/dev/null || true

{mirror_restore}apt-get clean
rm -rf /var/lib/apt/lists/*
cloud-init clean --logs --machine-id || {{ echo "cloud-init clean failed, using shell fallback" >&2; rm -rf /var/lib/cloud/instances /var/lib/cloud/instance /var/lib/cloud/sem /var/lib/cloud/data /var/log/cloud-init*; }}
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed /etc/ssh/ssh_host_*
rm -rf /home/golduser/.cache /tmp/*
find /var/log -type f -delete
{mirror_verify}sync
echo "OK" > /mnt/gvm-out/BUILD_OK
sync
trap - EXIT
set +e
timeout 10 systemctl --no-block poweroff 2>/dev/null || true
sleep 5
sync
echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
echo s > /proc/sysrq-trigger 2>/dev/null || true
sleep 1
echo u > /proc/sysrq-trigger 2>/dev/null || true
sleep 1
poweroff -ff 2>/dev/null || echo o > /proc/sysrq-trigger 2>/dev/null || poweroff
"""


def _make_builder_seed(
    seed_iso: Path,
    *,
    work_root: Path,
    proxy_port: int | None,
    mirror: str = 'official',
    mirror_direct: bool = False,
) -> None:
    tmp = Path(tempfile.mkdtemp(prefix='seed-', dir=str(work_root)))
    os.chmod(tmp, 0o700)
    script = _build_builder_script(proxy_port=proxy_port, mirror=mirror, mirror_direct=mirror_direct)
    try:
        (tmp / 'meta-data').write_text(f'instance-id: gold-build-{int(time.time())}\nlocal-hostname: gold-golden\n', encoding='utf-8')
        b64 = base64.b64encode(script.encode('utf-8')).decode('ascii')
        (tmp / 'user-data').write_text(
            '#cloud-config\n'
            'write_files:\n'
            '  - path: /usr/local/bin/gold-build-golden.sh\n'
            "    permissions: '0755'\n"
            '    encoding: b64\n'
            f'    content: {b64}\n'
            'runcmd:\n'
            '  - [bash, /usr/local/bin/gold-build-golden.sh]\n',
            encoding='utf-8',
        )
        subprocess.run(
            ['/usr/bin/hdiutil', 'makehybrid', '-iso', '-joliet', '-default-volume-name', 'cidata', '-o', str(seed_iso), str(tmp)],
            check=True, capture_output=True, text=True, timeout=60,
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_golden_template(
    state_dir: Path,
    source_dir: Path,
    *,
    staged_tar: Path | None = None,
    disk_gib: int = 16,
    proxy_port: int | None = None,
    mirror: str = 'official',
    status_file: Path | None = None,
    job_id: str = 'cli-build',
    build_timeout_seconds: float | None = None,
) -> dict:
    mirror_key = artifacts.validate_debian_mirror(mirror)
    started_at = _now_iso()
    cancel_requested = False
    prev_sigterm = None
    prev_sigint = None
    installed_signals = False
    build_policy: debian_policy.DebianBuildPacketPolicy | None = None

    def is_cancelled() -> bool:
        return cancel_requested

    def _check_cancelled() -> None:
        if cancel_requested:
            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')

    def _on_signal(_signum: int, _frame: object) -> None:
        nonlocal cancel_requested
        cancel_requested = True

    def report(phase: str, progress: int, message: str, error: str | None = None) -> None:
        _report_progress(
            status_file,
            job_id=job_id,
            phase=phase,
            progress=progress,
            message=message,
            started_at=started_at,
            error=error,
            packet_stats=build_policy.snapshot() if build_policy is not None else None,
        )

    if threading.current_thread() is threading.main_thread():
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        prev_sigint = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        installed_signals = True

    build_lock_fd: int | None = None
    try:
        build_lock_fd = _acquire_build_lock(state_dir)
        work_base = artifacts.tmp_root(state_dir)
        _cleanup_stale_builder_dirs(work_base)
        _check_cancelled()

        report('preparing_tools', 5, '正在检查网络环境并编译签名原生虚拟化引擎 GoldDebianVM')
        mirror_direct = _preflight_build_network(proxy_port=proxy_port, mirror=mirror_key)
        _check_cancelled()
        helper_bin = artifacts.ensure_helper_binary(source_dir, artifacts.debian_root(state_dir) / 'bin')
        _check_cancelled()

        report('preparing_tools', 12, '正在校验并准备 Red Hat 公证版 gvproxy 网络后端')
        gvproxy_bin = artifacts.ensure_debian_gvproxy(
            state_dir,
            allow_download=True,
            proxy_port=proxy_port,
            cancel_check=is_cancelled,
        )
        _check_cancelled()

        report('preparing_tools', 20, '正在下载并校验官方 Linux ARM64 Mihomo 核心')
        artifacts.ensure_mihomo_linux(
            state_dir,
            allow_download=True,
            proxy_port=proxy_port,
            cancel_check=is_cancelled,
        )
        _check_cancelled()

        dl_source_label = '官方源' if mirror_key == 'official' else artifacts.DEBIAN_MIRRORS[artifacts.DEBIAN_MIRRORS[mirror_key].cloud_mirror_key or 'official'].label
        report('downloading_debian', 26, f'正在获取并校验 Debian 13 官方镜像（来源：{dl_source_label}）')
        tar_result = ensure_debian_base_tar(
            state_dir,
            staged_tar=staged_tar,
            proxy_port=proxy_port,
            mirror=mirror_key,
            progress_cb=report,
            cancel_check=is_cancelled,
            return_source=True,
        )
        if not isinstance(tar_result, tuple):
            raise RuntimeError('expected (path, source) tuple from ensure_debian_base_tar')
        tar_path, cloud_source = tar_result
        _check_cancelled()

        # Canonical private 0700 workdir under STATE_DIR/debian/tmp (never symlinked /tmp!).
        work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir=str(work_base))).resolve(strict=True)
        os.chmod(work, 0o700)
        gvm_out = work / 'out'
        sock_dir: Path | None = None
        build_succeeded = False
        try:
            report('extracting_disk', 38, f'正在解压基础磁盘并调整容量至 {disk_gib} GiB')
            disk = work / 'disk.raw'
            efi = work / 'efi-vars.bin'
            gvm_out.mkdir(mode=0o700)
            _extract_sparse_disk_raw(tar_path, disk, disk_gib=disk_gib, cancel_check=is_cancelled)
            os.chmod(disk, 0o600)
            _check_cancelled()

            seed_iso = work / 'seed.iso'
            _make_builder_seed(
                seed_iso,
                work_root=work,
                proxy_port=proxy_port,
                mirror=mirror_key,
                mirror_direct=mirror_direct,
            )
            _check_cancelled()

            build_policy = debian_policy.DebianBuildPacketPolicy(proxy_port=proxy_port, guest_mac=GUEST_MAC)

            # Use short /private/tmp socket dir so AF_UNIX sun_path stays well under Darwin's 104-byte cap!
            sock_dir = artifacts.short_socket_dir('gb-')
            gv_sock, client_sock = sock_dir / 'gv.sock', sock_dir / 'f.sock'
            gv_cfg = work / 'gv.yaml'
            gv_cfg.write_text(
                'stack:\n'
                '  subnet: "192.168.127.0/24"\n'
                '  gatewayIP: "192.168.127.1"\n'
                '  deviceIP: "192.168.127.2"\n'
                '  hostIP: "192.168.127.254"\n'
                '  gatewayMacAddress: "5a:94:ef:e4:0c:dd"\n'
                '  dhcpStaticLeases:\n'
                f'    "192.168.127.2": "{GUEST_MAC}"\n',
                encoding='utf-8',
            )
            backend_log = (work / 'gvproxy.log').open('wb')
            backend = subprocess.Popen(
                [str(gvproxy_bin), '--config', str(gv_cfg), '--listen-vfkit', f'unixgram://{gv_sock}',
                 '--mtu', '1500'],
                stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
            )
            child = None
            host_sock = vm_sock = backend_sock = None
            sel = selectors.DefaultSelector()
            try:
                deadline = time.monotonic() + 15.0
                while not gv_sock.exists():
                    _check_cancelled()
                    if backend.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('gvproxy failed to start')
                    time.sleep(0.05)
                backend_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                backend_sock.bind(str(client_sock))
                backend_sock.connect(str(gv_sock))
                host_sock, vm_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                for s in (backend_sock, host_sock, vm_sock):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                backend_sock.send(b'VFKT')
                backend_sock.setblocking(False)
                host_sock.setblocking(False)
                vm_fd = vm_sock.fileno()
                os.set_inheritable(vm_fd, True)
                os.set_inheritable(build_lock_fd, True)
                report('installing_desktop_claude', 45, '正在启动隔离 VM 安装桌面环境、Chromium 与官方 Claude Desktop（耗时取决于网络速度）')
                child = subprocess.Popen(
                    [str(helper_bin), '--disk', str(disk), '--seed-iso', str(seed_iso),
                     '--efi-vars', str(efi), '--mac', GUEST_MAC, '--cpus', '4', '--memory-mib', '4096',
                     '--net-fd', str(vm_fd), '--serial-log', str(work / 'serial.log'),
                     '--share', f'gvm-out:{gvm_out}:rw'],
                    pass_fds=(vm_fd, build_lock_fd), stdin=subprocess.DEVNULL, close_fds=True,
                )
                vm_sock.close()
                vm_sock = None
                sel.register(host_sock, selectors.EVENT_READ, 'from_vm')
                sel.register(backend_sock, selectors.EVENT_READ, 'from_gv')
                timeout_secs = (
                    float(build_timeout_seconds)
                    if build_timeout_seconds is not None
                    else _build_timeout_seconds()
                )
                t_start = time.monotonic()
                t_end = t_start + timeout_secs
                last_step = ''
                last_poll = t_start - 2
                received = 0
                total_received = 0
                rate_window: deque[tuple[float, int]] = deque()
                last_activity_at = t_start
                last_progress_sig = ('', '', -1)
                blocked_since: float | None = None
                failure_path = gvm_out / 'failed'
                build_log_path = gvm_out / 'build.log'
                while child.poll() is None and time.monotonic() < t_end and not cancel_requested:
                    if backend.poll() is not None:
                        raise artifacts.DebianArtifactError('gvproxy_exited', '构建网络后端 gvproxy 异常退出')
                    step_file = gvm_out / 'step.txt'
                    now = time.monotonic()
                    if now - last_poll >= 1:
                        if failure_path.exists():
                            raise _guest_failure(failure_path)
                        cur = _guest_marker(step_file)
                        apt_raw = _guest_marker(gvm_out / 'apt')
                        log_size = _safe_regular_size(build_log_path)
                        progress_sig = (cur, apt_raw, log_size)
                        if received >= 4096 or progress_sig != last_progress_sig:
                            last_activity_at = now
                            last_progress_sig = progress_sig
                        rate_window.append((now, received))
                        while rate_window and now - rate_window[0][0] > 60.0:
                            rate_window.popleft()
                        if cur in BUILD_STEPS:
                            pct, message = BUILD_STEPS[cur]
                            if apt_raw:
                                fields = apt_raw.split()
                                if len(fields) == 3 and fields[0] == cur.removeprefix('STEP='):
                                    try:
                                        percent = float(fields[2])
                                    except ValueError:
                                        percent = -1
                                    if 0 <= percent <= 100 and fields[1] in ('dlstatus', 'pmstatus'):
                                        action = '软件包下载' if fields[1] == 'dlstatus' else '软件包安装'
                                        message += f' · {action} {percent:.1f}%'
                            rate = received / (now - last_poll) / 1048576
                            message += f' · 虚拟机接收 {rate:.2f} MiB/s'
                            if message != last_step:
                                report('installing_desktop_claude', pct, message)
                                last_step = message
                        snap = build_policy.snapshot()
                        counters = snap.get('counters') or {}
                        if (proxy_port is None or mirror_direct) and counters.get('drop.non_public_ip', 0) >= 5 and total_received < 16384:
                            if blocked_since is None:
                                blocked_since = now
                            elif now - blocked_since >= _NETWORK_BLOCK_ABORT_SECONDS:
                                avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                                block_msg = (
                                    '国内镜像直连出站被策略拦截（疑似本机代理 Fake-IP），请改用官方源后重试'
                                    if proxy_port is not None
                                    else '构建虚拟机出站被策略拦截（疑似本机代理 Fake-IP 或非公网 DNS 解析）'
                                )
                                raise artifacts.DebianArtifactError(
                                    'fake_ip_dns_detected',
                                    _format_build_diagnostics(
                                        block_msg,
                                        last_step=last_step,
                                        avg_rate_mib=avg_rate,
                                        packet_stats=snap,
                                        job_id=job_id,
                                        proxy_port=proxy_port,
                                    ),
                                )
                        else:
                            blocked_since = None
                        if now - last_activity_at >= _STALL_ABORT_SECONDS:
                            avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                            raise artifacts.DebianArtifactError(
                                'golden_build_stalled',
                                _format_build_diagnostics(
                                    'Debian 13 母镜像构建长时间无进展，已提前中止且未发布不完整磁盘',
                                    last_step=last_step,
                                    avg_rate_mib=avg_rate,
                                    packet_stats=snap,
                                    job_id=job_id,
                                    proxy_port=proxy_port,
                                ),
                            )
                        received = 0
                        last_poll = now
                    for key, _ in sel.select(timeout=0.05):
                        for _ in range(_MAX_FRAMES_PER_POLL):
                            try:
                                data, _, flags, _ = key.fileobj.recvmsg(4096)
                            except BlockingIOError:
                                break
                            if not data or (flags & socket.MSG_TRUNC):
                                continue
                            if key.data == 'from_vm':
                                if not build_policy.allow_outbound(data):
                                    continue
                                target = backend_sock
                            else:
                                if not build_policy.allow_inbound(data):
                                    continue
                                target = host_sock
                            try:
                                sent = target.send(data)
                                if key.data == 'from_gv':
                                    received += sent
                                    total_received += sent
                            except OSError as exc:
                                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                    pass
                                else:
                                    raise

                _check_cancelled()

                # Require BOTH clean guest poweroff (returncode == 0) AND post-sync BUILD_OK!
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        try:
                            child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            pass
                    now = time.monotonic()
                    avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                    raise artifacts.DebianArtifactError(
                        'golden_build_timeout',
                        _format_build_diagnostics(
                            'Debian 13 母镜像构建超时，未发布不完整磁盘',
                            last_step=last_step,
                            avg_rate_mib=avg_rate,
                            packet_stats=build_policy.snapshot(),
                            job_id=job_id,
                            proxy_port=proxy_port,
                        ),
                    )
                if failure_path.exists():
                    raise _guest_failure(failure_path)
                if child.returncode != 0 or not (gvm_out / 'BUILD_OK').is_file():
                    raise artifacts.DebianArtifactError('golden_build_failed', 'Debian 13 母镜像构建未正常完成，已保留上一代模板')

                report('importing_golden', 95, '正在发布新代际 Debian 13 母镜像并原子切换')
                meta = artifacts.import_golden_template(
                    state_dir,
                    disk,
                    efi,
                    features={
                        'claude_desktop': True,
                        'claude_cli': True,
                        'chromium': True,
                        'tint2': True,
                        'lxterminal': True,
                        'cjk_fonts': True,
                        'apt_mirror': mirror_key,
                        'cloud_image_source': cloud_source,
                    },
                )
                build_succeeded = True
                report('completed', 100, f'Debian 13 母镜像已构建完成（实占 {meta["allocated_mib"]} MiB）')
                return meta
            finally:
                sel.close()
                for s in (host_sock, vm_sock, backend_sock):
                    if s is not None:
                        s.close()
                if child and child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
                if backend.poll() is None:
                    backend.terminate()
                    try:
                        backend.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        backend.kill()
                        backend.wait(timeout=5)
                backend_log.close()
                if build_policy is not None:
                    print(f'[debian_builder] Packet filter stats: {build_policy.snapshot()}', file=sys.stderr, flush=True)
        finally:
            if not build_succeeded:
                try:
                    _preserve_failure_logs(state_dir, work, gvm_out, job_id)
                except OSError:
                    pass
            if sock_dir is not None:
                shutil.rmtree(sock_dir, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)
    except Exception as exc:
        err_code = getattr(exc, 'code', type(exc).__name__)
        msg = str(exc) if isinstance(exc, artifacts.DebianArtifactError) else f'母镜像构建失败：{type(exc).__name__}'
        terminal_phase = 'cancelled' if err_code == 'golden_build_cancelled' else 'failed'
        report(terminal_phase, 0, msg, error=err_code)
        raise
    finally:
        if build_lock_fd is not None:
            try:
                os.close(build_lock_fd)
            except OSError:
                pass
        if installed_signals:
            signal.signal(signal.SIGTERM, prev_sigterm)
            signal.signal(signal.SIGINT, prev_sigint)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--debian-tar-xz', type=Path, default=None)
    ap.add_argument('--disk-gib', type=int, default=16)
    ap.add_argument('--proxy-port', type=int, default=None)
    ap.add_argument('--mirror', choices=tuple(artifacts.DEBIAN_MIRRORS), default='official')
    ap.add_argument('--status-file', type=Path, default=None)
    ap.add_argument('--job-id', default='cli-build')
    args = ap.parse_args(argv)
    try:
        meta = build_golden_template(
            args.state_dir,
            args.source_dir,
            staged_tar=args.debian_tar_xz,
            disk_gib=args.disk_gib,
            proxy_port=args.proxy_port,
            mirror=args.mirror,
            status_file=args.status_file,
            job_id=args.job_id,
        )
    except Exception as exc:
        print(f'[debian_builder] Failed: {exc}', file=sys.stderr, flush=True)
        return 1
    print(meta)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
