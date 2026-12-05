"""Pinned artifact verification, Swift helper build, verified gvproxy staging,
and generational atomic golden template management for the native Debian 13 ARM64 VZ engine.

No import side effects; Python 3.9+ stdlib + repo host_tools/host_artifacts only.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import errno
import gzip
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from types import MappingProxyType
import urllib.parse
import urllib.request
import uuid

import host_artifacts
import host_tools
import managed_registry as registry
import quarantine_policy


class DebianArtifactError(ValueError):
    """Sanitized public error with a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class PinnedArtifact:
    key: str
    version: str
    url: str
    size_bytes: int
    sha256: str
    filename: str
    allowed_hosts: tuple[str, ...]


DEBIAN_13_IMAGE = PinnedArtifact(
    key='debian-13-genericcloud-arm64',
    version='13-trixie-20261130-2678',
    url='https://cloud.debian.org/images/cloud/trixie/20261130-2678/debian-13-genericcloud-arm64-20261130-2678.tar.xz',
    size_bytes=219750512,
    sha256='456dce80d4fa7e45479f5a5ea6a9abeeded45bdfb12fefdeb1bc1aa8c9b76926',
    filename='debian-13-genericcloud-arm64-20261130-2678.tar.xz',
    allowed_hosts=('cloud.debian.org', 'cdimage.debian.org', 'deb.debian.org', 'ftp.acc.umu.se', '.ftp.acc.umu.se'),
)

MIHOMO_LINUX_ARM64 = PinnedArtifact(
    key='mihomo-linux-arm64',
    version='v1.19.34',
    url='https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-arm64-v1.19.34.gz',
    size_bytes=20684679,
    sha256='daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f',
    filename='mihomo-linux-arm64-v1.19.34.gz',
    allowed_hosts=('github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'),
)

ANTHROPIC_APT_GPG_FPR = '31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE'
PINYIN_PACKAGES = ('fcitx5', 'fcitx5-pinyin', 'fcitx5-frontend-gtk3', 'fcitx5-frontend-gtk4')
HELPER_NAME = 'GoldDebianVM'
HELPER_SOURCE = 'GoldDebianVM.swift'
HELPER_ENTITLEMENTS = 'CleanVMInstaller.entitlements.plist'
GEN_ID_RE = re.compile(r'^[0-9a-f]{32}$')
_MIRROR_HOST_RE = re.compile(r'^[a-z0-9][a-z0-9.-]{0,126}[a-z0-9]$')
_CLOUD_IMAGE_MIRROR_PREFIX = '/debian-cdimage/cloud/trixie/20261130-2678'


@dataclass(frozen=True)
class DebianMirrorSpec:
    key: str
    label: str
    apt_host: str
    cloud_mirror_key: str | None = None
    cloud_host: str | None = None
    cloud_path_prefix: str | None = None


DEBIAN_MIRRORS: MappingProxyType[str, DebianMirrorSpec] = MappingProxyType({
    'official': DebianMirrorSpec(
        key='official',
        label='官方源（deb.debian.org）',
        apt_host='deb.debian.org',
        cloud_mirror_key=None,
        cloud_host=None,
        cloud_path_prefix=None,
    ),
    'ustc': DebianMirrorSpec(
        key='ustc',
        label='中科大镜像（USTC）',
        apt_host='mirrors.ustc.edu.cn',
        cloud_mirror_key='ustc',
        cloud_host='mirrors.ustc.edu.cn',
        cloud_path_prefix=_CLOUD_IMAGE_MIRROR_PREFIX,
    ),
    'nju': DebianMirrorSpec(
        key='nju',
        label='南京大学镜像（NJU）',
        apt_host='mirrors.nju.edu.cn',
        cloud_mirror_key='nju',
        cloud_host='mirrors.nju.edu.cn',
        cloud_path_prefix=_CLOUD_IMAGE_MIRROR_PREFIX,
    ),
    'sjtu': DebianMirrorSpec(
        key='sjtu',
        label='上海交大镜像（SJTU）',
        apt_host='mirror.sjtu.edu.cn',
        cloud_mirror_key='sjtu',
        cloud_host='mirror.sjtu.edu.cn',
        cloud_path_prefix=_CLOUD_IMAGE_MIRROR_PREFIX,
    ),
    'tuna': DebianMirrorSpec(
        key='tuna',
        label='清华大学镜像（TUNA）',
        apt_host='mirrors.tuna.tsinghua.edu.cn',
        cloud_mirror_key='ustc',
        cloud_host=None,
        cloud_path_prefix=None,
    ),
    'aliyun': DebianMirrorSpec(
        key='aliyun',
        label='阿里云镜像（Aliyun）',
        apt_host='mirrors.aliyun.com',
        cloud_mirror_key='ustc',
        cloud_host=None,
        cloud_path_prefix=None,
    ),
})


def _assert_mirror_catalog_invariants() -> None:
    for key, spec in DEBIAN_MIRRORS.items():
        if key != spec.key or not _MIRROR_HOST_RE.fullmatch(spec.apt_host):
            raise RuntimeError(f'invalid apt_host for {key}')
        if spec.cloud_host is not None:
            if not _MIRROR_HOST_RE.fullmatch(spec.cloud_host):
                raise RuntimeError(f'invalid cloud_host for {key}')
            if spec.cloud_path_prefix != _CLOUD_IMAGE_MIRROR_PREFIX:
                raise RuntimeError(f'invalid cloud_path_prefix for {key}')
        if spec.cloud_mirror_key is not None:
            target = DEBIAN_MIRRORS[spec.cloud_mirror_key]
            if target.cloud_host is None or target.cloud_path_prefix != _CLOUD_IMAGE_MIRROR_PREFIX:
                raise RuntimeError(f'invalid cloud_mirror_key target for {key}')


_assert_mirror_catalog_invariants()


def validate_debian_mirror(raw: object) -> str:
    """Strictly validate mirror selection key; never strips, lowercases, or accepts arbitrary URLs."""
    if raw is None:
        return 'official'
    if type(raw) is not str or raw not in DEBIAN_MIRRORS:
        raise DebianArtifactError('invalid_mirror', '软件源镜像选项无效')
    return raw


def debian_cloud_image_candidates(mirror_key: str = 'official') -> tuple[tuple[str, PinnedArtifact], ...]:
    """Return ordered (source_key, PinnedArtifact) download candidates, always ending with official."""
    key = validate_debian_mirror(mirror_key)
    spec = DEBIAN_MIRRORS[key]
    if spec.cloud_mirror_key is None:
        return (('official', DEBIAN_13_IMAGE),)
    cloud_spec = DEBIAN_MIRRORS[spec.cloud_mirror_key]
    if cloud_spec.cloud_host is None or cloud_spec.cloud_path_prefix is None:
        raise RuntimeError(f'missing cloud mirror config for {cloud_spec.key}')
    mirror_artifact = replace(
        DEBIAN_13_IMAGE,
        url=f'https://{cloud_spec.cloud_host}{cloud_spec.cloud_path_prefix}/{DEBIAN_13_IMAGE.filename}',
        allowed_hosts=(cloud_spec.cloud_host,),
    )
    return ((cloud_spec.key, mirror_artifact), ('official', DEBIAN_13_IMAGE))


def _host_allowed(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    normalized = (host or '').lower().rstrip('.')
    if not normalized:
        return False
    for entry in allowed_hosts:
        rule = entry.lower()
        if rule.startswith('.'):
            if normalized.endswith(rule) and len(normalized) > len(rule):
                return True
        elif normalized == rule:
            return True
    return False


class _PinnedHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed HTTPS redirect handler restricted to explicit allowlisted hosts."""

    def __init__(self, allowed_hosts: tuple[str, ...]) -> None:
        super().__init__()
        self._allowed = tuple(h.lower() for h in allowed_hosts)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlsplit(target)
        host = (parsed.hostname or '').lower()
        if parsed.scheme != 'https' or not _host_allowed(host, self._allowed):
            raise DebianArtifactError('disallowed_redirect', '下载重定向到未授权地址，已拒绝')
        return super().redirect_request(req, fp, code, msg, headers, target)


def pinned_urlopen(artifact: PinnedArtifact, *, timeout: int = 180, proxy_port: int | None = None):
    parsed = urllib.parse.urlsplit(artifact.url)
    if parsed.scheme != 'https' or not _host_allowed(parsed.hostname or '', artifact.allowed_hosts):
        raise DebianArtifactError('disallowed_url', '下载地址不在受信任白名单内')
    proxies = {}
    if proxy_port is not None:
        if type(proxy_port) is not int or not 1024 <= proxy_port <= 65535:
            raise DebianArtifactError('invalid_proxy_port', '本机回环代理端口无效')
        proxies = {'https': f'http://127.0.0.1:{proxy_port}', 'http': f'http://127.0.0.1:{proxy_port}'}
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(proxies),
        _PinnedHTTPSRedirectHandler(artifact.allowed_hosts),
    )
    req = urllib.request.Request(artifact.url, headers={'User-Agent': 'GoldVMManager/1.6'})
    return opener.open(req, timeout=timeout)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def copy_staged_verified(staged_src: Path, dst_dir: Path, expected: PinnedArtifact) -> Path:
    """Copy a local staged archive into a private temp file FIRST, then verify exact bytes."""
    src = registry.safe_path(Path(staged_src), must_exist=True)
    info = src.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise DebianArtifactError('unsafe_staged_file', '本地制品文件类型不安全')
    registry.private_dir(dst_dir)
    fd, tmp_name = tempfile.mkstemp(prefix='.staged-', dir=str(dst_dir))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        h = hashlib.sha256()
        total = 0
        with src.open('rb') as fin, tmp.open('wb') as fout:
            while True:
                chunk = fin.read(512 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > expected.size_bytes + 1024:
                    raise DebianArtifactError(f'{expected.key}_size_exceeded', '本地制品体积超出预期')
                h.update(chunk)
                fout.write(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        if total != expected.size_bytes or h.hexdigest() != expected.sha256:
            raise DebianArtifactError(f'{expected.key}_digest_mismatch', '本地制品校验和不匹配，已拒绝使用')
        os.chmod(tmp, 0o600)
        final_path = dst_dir / expected.filename
        os.replace(str(tmp), str(final_path))
        registry.sync_directory(dst_dir)
        return final_path
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _verify_regular_owned(path: Path, *, executable: bool = False) -> os.stat_result:
    registry.safe_path(path, must_exist=True)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise DebianArtifactError('unsafe_file', '文件权限或归属不符合安全要求')
    if executable and not (info.st_mode & stat.S_IXUSR):
        raise DebianArtifactError('not_executable', '目标可执行文件缺少运行权限')
    return info


def debian_root(state_dir: Path) -> Path:
    return Path(state_dir) / 'debian'


def golden_dir(state_dir: Path) -> Path:
    return debian_root(state_dir) / 'golden'


def cache_dir(state_dir: Path) -> Path:
    return debian_root(state_dir) / 'cache'


def tmp_root(state_dir: Path) -> Path:
    root = debian_root(state_dir) / 'tmp'
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(root)
    return root.resolve(strict=True)


def short_socket_dir(prefix: str = 'g-') -> Path:
    """Create a short private 0700 directory for AF_UNIX sockets.

    macOS Darwin sun_path is capped at 104 bytes; ~/Library/Application Support/...
    paths easily exceed 104 bytes and fail AF_UNIX bind() with 'path too long'.
    Only ephemeral Unix domain sockets live here; disks/seeds stay under STATE_DIR.
    """
    base = Path('/private/tmp') if sys.platform == 'darwin' else Path(tempfile.gettempdir()).resolve(strict=True)
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(base))).resolve(strict=True)
    os.chmod(path, 0o700)
    return path


def helper_receipt_path(build_dir: Path) -> Path:
    return build_dir / (HELPER_NAME + '.receipt.json')


def ensure_helper_binary(source_dir: Path, build_dir: Path) -> Path:
    """Compile and ad-hoc sign GoldDebianVM.swift with Virtualization entitlement."""
    source_dir = registry.safe_path(Path(source_dir), must_exist=True)
    build_dir = Path(build_dir)
    registry.private_dir(build_dir.parent)
    registry.private_dir(build_dir)

    src = registry.safe_path(source_dir / HELPER_SOURCE, must_exist=True)
    ent = registry.safe_path(source_dir / HELPER_ENTITLEMENTS, must_exist=True)
    src_sha = sha256_file(src)
    ent_sha = sha256_file(ent)

    binary = build_dir / HELPER_NAME
    receipt_file = helper_receipt_path(build_dir)
    if binary.is_file() and not binary.is_symlink() and receipt_file.is_file():
        try:
            receipt = registry.read_private(receipt_file)
            if (isinstance(receipt, dict)
                    and receipt.get('source_sha256') == src_sha
                    and receipt.get('entitlements_sha256') == ent_sha
                    and receipt.get('binary_sha256') == sha256_file(binary)):
                _verify_regular_owned(binary, executable=True)
                return binary
        except (ValueError, OSError, DebianArtifactError):
            pass

    fd, tmp_name = tempfile.mkstemp(prefix='.GoldDebianVM-', dir=str(build_dir))
    os.close(fd)
    tmp_bin = Path(tmp_name)
    try:
        compile_res = subprocess.run(
            ['/usr/bin/swiftc', '-swift-version', '5', '-O', '-target', 'arm64-apple-macos14.0',
             str(src), '-framework', 'Foundation', '-framework', 'Virtualization', '-o', str(tmp_bin)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180, check=False,
        )
        if compile_res.returncode != 0:
            raise DebianArtifactError('swift_compile_failed', '无法编译原生 Debian 虚拟化引擎 GoldDebianVM')
        sign_res = subprocess.run(
            ['/usr/bin/codesign', '--force', '--sign', '-', '--entitlements', str(ent), str(tmp_bin)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
        )
        if sign_res.returncode != 0:
            raise DebianArtifactError('codesign_failed', '无法为 GoldDebianVM 签署 Virtualization 权限')
        os.chmod(tmp_bin, 0o700)
        os.replace(str(tmp_bin), str(binary))
        registry.sync_directory(build_dir)
        receipt_data = {
            'version': 1,
            'helper': HELPER_NAME,
            'source_sha256': src_sha,
            'entitlements_sha256': ent_sha,
            'binary_sha256': sha256_file(binary),
        }
        registry.write_private(receipt_file, receipt_data)
        return binary
    finally:
        if tmp_bin.exists():
            try:
                tmp_bin.unlink()
            except OSError:
                pass


_GVPROXY_VERIFY_CACHE_LOCK = threading.Lock()
_GVPROXY_VERIFY_CACHE: dict[tuple[str, int, int, int, int, int], bool] = {}
_GVPROXY_CACHE_MAX = 64


def _gvproxy_matches_pin(path: Path, *, full_verify: bool = False) -> bool:
    """Verify candidate matches pinned host_tools.GVPROXY_SHA256 & Red Hat notarization."""
    try:
        info = _verify_regular_owned(path, executable=False)
        if info.st_size != host_tools.GVPROXY_SIZE:
            return False
        if full_verify:
            host_tools.verify_gvproxy(path)
            return True
        cache_key = (
            str(path),
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
        with _GVPROXY_VERIFY_CACHE_LOCK:
            cached = _GVPROXY_VERIFY_CACHE.get(cache_key)
        if cached is not None:
            return cached
        matched = sha256_file(path) == host_tools.GVPROXY_SHA256
        with _GVPROXY_VERIFY_CACHE_LOCK:
            if len(_GVPROXY_VERIFY_CACHE) >= _GVPROXY_CACHE_MAX:
                _GVPROXY_VERIFY_CACHE.clear()
            _GVPROXY_VERIFY_CACHE[cache_key] = matched
        return matched
    except (ValueError, OSError, DebianArtifactError, host_tools.HostToolError):
        return False


def locate_gvproxy(state_dir: Path, *, full_verify: bool = False, require_executable: bool = True) -> Path | None:
    """Locate a pinned, Red Hat signed gvproxy binary under state_dir.

    Never executes arbitrary files by filename: every candidate MUST match
    host_tools.GVPROXY_SIZE and host_tools.GVPROXY_SHA256 (and full codesign +
    spctl notarization when full_verify=True). Recognizes both Debian's staged
    copy, host_tools' canonical `tools/gvproxy-tool-*/gvproxy`, and existing
    verified `environments/*/gvproxy-darwin`.
    """
    state_dir = Path(state_dir)
    if not state_dir.is_dir():
        return None

    candidates: list[Path] = []
    staged = debian_root(state_dir) / 'bin' / 'gvproxy'
    if staged.is_file() and not staged.is_symlink():
        candidates.append(staged)

    tools_dir = state_dir / 'tools'
    if tools_dir.is_dir() and not tools_dir.is_symlink():
        for entry in sorted(tools_dir.glob('gvproxy-tool-*/gvproxy')):
            candidates.append(entry)

    envs_dir = state_dir / 'environments'
    if envs_dir.is_dir() and not envs_dir.is_symlink():
        for entry in sorted(envs_dir.glob('*/gvproxy-darwin')):
            candidates.append(entry)

    for candidate in candidates:
        if require_executable:
            try:
                if not (candidate.lstat().st_mode & stat.S_IXUSR):
                    continue
            except OSError:
                continue
        if _gvproxy_matches_pin(candidate, full_verify=full_verify):
            return candidate
    return None


def ensure_debian_gvproxy(
    state_dir: Path,
    *,
    allow_download: bool = False,
    proxy_port: int | None = None,
    cancel_check=None,
    deadline_seconds: int = 1800,
) -> Path:
    """Ensure a Red Hat verified, owner-executable gvproxy copy exists in debian/bin/gvproxy."""
    state_dir = Path(state_dir)
    bin_dir = debian_root(state_dir) / 'bin'
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(bin_dir)
    target = bin_dir / 'gvproxy'

    if target.is_file() and not target.is_symlink() and _gvproxy_matches_pin(target, full_verify=True):
        if not (target.lstat().st_mode & stat.S_IXUSR):
            os.chmod(target, 0o700)
        return target

    source = locate_gvproxy(state_dir, full_verify=True, require_executable=False)
    if source is None:
        if not allow_download:
            raise DebianArtifactError('gvproxy_missing', '缺少经过 Red Hat 签名与公证核验的 gvproxy 后端')
        if proxy_port is not None and (type(proxy_port) is not int or not 1024 <= proxy_port <= 65535):
            raise DebianArtifactError('invalid_proxy_port', '下载代理端口必须在 1024..65535 之间')
        if type(deadline_seconds) is not int or not 0 < deadline_seconds <= host_artifacts.MAX_DEADLINE_SECONDS:
            raise DebianArtifactError('invalid_deadline', '下载超时上限参数无效')
        loopback_proxy = f'http://127.0.0.1:{proxy_port}' if proxy_port is not None else None
        try:
            package = host_artifacts.acquire(
                'podman-installer',
                state_dir / 'host-materials',
                loopback_proxy=loopback_proxy,
                cancelled=cancel_check,
                deadline_seconds=deadline_seconds,
            )
            receipt = host_tools.ensure_gvproxy(state_dir / 'tools', artifact_receipt=package)
            source = Path(receipt.executable_path)
        except (host_artifacts.ArtifactError, host_tools.HostToolError) as exc:
            if getattr(exc, 'code', None) == 'cancelled':
                raise DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消') from None
            raise DebianArtifactError('gvproxy_acquire_failed', f'无法获取或验签官方 gvproxy（{exc.code}）') from None

    # Copy verified bytes into private debian/bin/gvproxy (preserving quarantine if present).
    # Use stream copy instead of shutil.copyfile because Python on macOS uses _fcopyfile,
    # which lets XNU attach a rewritten com.apple.quarantine value (0283;...;;) that fails
    # quarantine_policy.propagate's exact-match check.
    fd, tmp_name = tempfile.mkstemp(prefix='.gvproxy-', dir=str(bin_dir))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        with source.open('rb') as src_f, tmp.open('wb') as dst_f:
            shutil.copyfileobj(src_f, dst_f, length=1024 * 1024)
            dst_f.flush()
            os.fsync(dst_f.fileno())
        if sys.platform == 'darwin':
            has_quarantine = False
            try:
                quarantine_policy.read(source)
                has_quarantine = True
            except quarantine_policy.QuarantineError:
                has_quarantine = False
            if has_quarantine:
                try:
                    quarantine_policy.propagate(source, tmp)
                except (quarantine_policy.QuarantineError, OSError, ValueError):
                    raise DebianArtifactError('gvproxy_quarantine_failed', '无法保留官方 gvproxy 的隔离属性') from None
        os.chmod(tmp, 0o700)
        host_tools.verify_gvproxy(tmp)
        os.replace(str(tmp), str(target))
        registry.sync_directory(bin_dir)
        registry.write_private(bin_dir / 'gvproxy.receipt.json', {
            'version': 1,
            'sha256': host_tools.GVPROXY_SHA256,
            'team_id': host_tools.GVPROXY_TEAM,
            'notarized': True,
        })
        return target
    except host_tools.HostToolError as exc:
        raise DebianArtifactError('gvproxy_verify_failed', f'gvproxy 签名或公证核验未通过（{exc.code}）') from None
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def ensure_mihomo_linux(
    state_dir: Path,
    *,
    allow_download: bool = False,
    staged_gz: Path | None = None,
    proxy_port: int | None = None,
    cancel_check=None,
) -> Path:
    """Verify and unpack the pinned official Mihomo Linux ARM64 binary."""
    cdir = cache_dir(state_dir)
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(cdir)
    target = cdir / 'mihomo-linux-arm64'
    receipt_path = cdir / 'mihomo-linux-arm64.json'

    if target.is_file() and not target.is_symlink() and receipt_path.is_file():
        try:
            rec = registry.read_private(receipt_path)
            if (isinstance(rec, dict)
                    and rec.get('archive_sha256') == MIHOMO_LINUX_ARM64.sha256
                    and rec.get('version') == MIHOMO_LINUX_ARM64.version
                    and rec.get('binary_sha256') == sha256_file(target)):
                _verify_regular_owned(target, executable=True)
                return target
        except (ValueError, OSError, DebianArtifactError):
            pass

    archive = cdir / MIHOMO_LINUX_ARM64.filename
    if staged_gz is not None:
        try:
            archive = copy_staged_verified(staged_gz, cdir, MIHOMO_LINUX_ARM64)
        except DebianArtifactError as exc:
            raise DebianArtifactError('mihomo_digest_mismatch', str(exc)) from None
    elif not (archive.is_file() and not archive.is_symlink()
              and archive.stat().st_size == MIHOMO_LINUX_ARM64.size_bytes
              and sha256_file(archive) == MIHOMO_LINUX_ARM64.sha256):
        if not allow_download:
            raise DebianArtifactError('mihomo_missing', '缺少已校验的 Linux ARM64 Mihomo 核心文件')
        fd, tmp_name = tempfile.mkstemp(prefix='.mihomo-', suffix='.gz.part', dir=str(cdir))
        os.close(fd)
        tmp_gz = Path(tmp_name)
        try:
            with pinned_urlopen(MIHOMO_LINUX_ARM64, timeout=45, proxy_port=proxy_port) as resp, tmp_gz.open('wb') as out:
                h = hashlib.sha256()
                total = 0
                while True:
                    if callable(cancel_check) and cancel_check():
                        raise DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MIHOMO_LINUX_ARM64.size_bytes + 1024:
                        raise DebianArtifactError('mihomo_size_exceeded', 'Mihomo 下载体积超出预期')
                    h.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            if total != MIHOMO_LINUX_ARM64.size_bytes or h.hexdigest() != MIHOMO_LINUX_ARM64.sha256:
                raise DebianArtifactError('mihomo_digest_mismatch', 'Mihomo 下载校验和不匹配，已拒绝使用')
            os.chmod(tmp_gz, 0o600)
            os.replace(str(tmp_gz), str(archive))
        finally:
            if tmp_gz.exists():
                try:
                    tmp_gz.unlink()
                except OSError:
                    pass

    fd, tmp_bin_name = tempfile.mkstemp(prefix='.mihomo-bin-', dir=str(cdir))
    os.close(fd)
    tmp_bin = Path(tmp_bin_name)
    try:
        with gzip.open(archive, 'rb') as gz, tmp_bin.open('wb') as out:
            shutil.copyfileobj(gz, out, length=512 * 1024)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp_bin, 0o700)
        os.replace(str(tmp_bin), str(target))
        registry.sync_directory(cdir)
        registry.write_private(receipt_path, {
            'version': MIHOMO_LINUX_ARM64.version,
            'archive_sha256': MIHOMO_LINUX_ARM64.sha256,
            'binary_sha256': sha256_file(target),
            'size_bytes': target.stat().st_size,
        })
        return target
    finally:
        if tmp_bin.exists():
            try:
                tmp_bin.unlink()
            except OSError:
                pass


def _sparse_copy_file(src: Path, dst: Path, chunk_size: int = 1024 * 1024) -> None:
    """Pure-Python sparse-aware file copy preserving holes without allocating zero blocks."""
    total_size = src.stat().st_size
    with src.open('rb') as fin, dst.open('wb') as fout:
        if hasattr(os, 'SEEK_DATA') and hasattr(os, 'SEEK_HOLE'):
            src_fd = fin.fileno()
            pos = 0
            while pos < total_size:
                try:
                    data_start = os.lseek(src_fd, pos, os.SEEK_DATA)
                except OSError as exc:
                    if exc.errno == errno.ENXIO:
                        break
                    data_start = pos
                try:
                    hole_start = os.lseek(src_fd, data_start, os.SEEK_HOLE)
                except OSError:
                    hole_start = total_size
                os.lseek(src_fd, data_start, os.SEEK_SET)
                fout.seek(data_start)
                remaining = hole_start - data_start
                while remaining > 0:
                    buf = os.read(src_fd, min(chunk_size, remaining))
                    if not buf:
                        break
                    fout.write(buf)
                    remaining -= len(buf)
                pos = hole_start
            fout.truncate(total_size)
            return

        zero_chunk = b'\x00' * chunk_size
        offset = 0
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            if (len(chunk) == chunk_size and chunk == zero_chunk) or not any(chunk):
                offset += len(chunk)
                continue
            fout.seek(offset)
            fout.write(chunk)
            offset += len(chunk)
        fout.truncate(total_size)


def apfs_clone_file(src: Path, dst: Path) -> None:
    """Copy a disk image using APFS copy-on-write (cp -c) on macOS, or sparse/reflink copy elsewhere."""
    src = registry.safe_path(src, must_exist=True)
    registry.safe_path(dst, must_exist=False)
    if sys.platform == 'darwin':
        try:
            res = subprocess.run(
                ['/bin/cp', '-c', str(src), str(dst)],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
            )
        except subprocess.TimeoutExpired:
            try:
                dst.unlink(missing_ok=True)
            except OSError:
                pass
            raise DebianArtifactError('clone_timeout', 'APFS 写时复制磁盘克隆超时') from None
        except OSError:
            raise DebianArtifactError('clone_failed', '无法执行 APFS 写时复制磁盘克隆') from None
        if res.returncode != 0:
            try:
                dst.unlink(missing_ok=True)
            except OSError:
                pass
            raise DebianArtifactError('clone_failed', 'APFS 写时复制磁盘克隆失败（请确认状态目录位于 APFS 卷且磁盘空间充足）')
        os.chmod(dst, 0o600)
        return

    cp_bin = shutil.which('cp')
    copied = False
    if cp_bin:
        try:
            res = subprocess.run(
                [cp_bin, '--reflink=auto', '--sparse=always', str(src), str(dst)],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
            )
            if res.returncode == 0:
                copied = True
            else:
                try:
                    dst.unlink(missing_ok=True)
                except OSError:
                    pass
        except (OSError, subprocess.TimeoutExpired):
            try:
                dst.unlink(missing_ok=True)
            except OSError:
                pass
    if not copied:
        _sparse_copy_file(src, dst)
    os.chmod(dst, 0o600)


def resolve_active_golden(state_dir: Path) -> tuple[Path, Path, dict] | None:
    """Return (disk_path, efi_path, meta) from a single immutable published generation."""
    gdir = golden_dir(state_dir)
    current_file = gdir / 'current.json'
    if current_file.is_file() and not current_file.is_symlink():
        try:
            cur = registry.read_private(current_file)
            if isinstance(cur, dict) and cur.get('version') == 1 and GEN_ID_RE.fullmatch(str(cur.get('generation', ''))):
                gen_dir = gdir / 'releases' / cur['generation']
                disk = gen_dir / 'disk.raw'
                efi = gen_dir / 'efi-vars.bin'
                meta = registry.read_private(gen_dir / 'template.json')
                if disk.is_file() and efi.is_file() and isinstance(meta, dict):
                    return disk, efi, meta
        except (ValueError, OSError):
            return None

    # Backwards-compat read for pre-generational golden/disk.raw layout.
    disk = gdir / 'disk.raw'
    efi = gdir / 'efi-vars.bin'
    if disk.is_file() and not disk.is_symlink() and efi.is_file() and not efi.is_symlink():
        try:
            meta = registry.read_private(gdir / 'template.json')
        except (ValueError, OSError):
            meta = None
        if not isinstance(meta, dict):
            st = disk.stat()
            meta = {
                'version': 1,
                'os': 'debian-13-arm64',
                'label': 'Debian 13 ARM64',
                'logical_gib': round(st.st_size / (1024 ** 3), 1),
                'allocated_mib': round((st.st_blocks * 512) / (1024 * 1024), 1),
                'features': {},
            }
        return disk, efi, meta
    return None


def import_golden_template(
    state_dir: Path,
    source_disk: Path,
    source_efi: Path,
    *,
    label: str = 'Debian 13 ARM64 + Claude Desktop + Chromium',
    features: dict | None = None,
) -> dict:
    """Publish a golden template into a fresh immutable generation directory and atomically
    flip golden/current.json under state_lock. Previous generation stays intact on failure.
    """
    src_disk = registry.safe_path(Path(source_disk), must_exist=True)
    src_efi = registry.safe_path(Path(source_efi), must_exist=True)
    if not src_disk.is_file() or src_disk.stat().st_size < 512 * 1024 * 1024:
        raise DebianArtifactError('invalid_golden_disk', '母镜像磁盘文件无效或过小')
    if not src_efi.is_file() or src_efi.stat().st_size < 4096:
        raise DebianArtifactError('invalid_golden_efi', '母镜像 EFI 变量文件无效')

    gdir = golden_dir(state_dir)
    releases_dir = gdir / 'releases'
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(gdir)
    registry.private_dir(releases_dir)

    gen_id = uuid.uuid4().hex
    gen_dir = releases_dir / gen_id
    registry.private_dir(gen_dir)
    try:
        dst_disk = gen_dir / 'disk.raw'
        dst_efi = gen_dir / 'efi-vars.bin'
        apfs_clone_file(src_disk, dst_disk)
        shutil.copyfile(src_efi, dst_efi)
        os.chmod(dst_efi, 0o600)
        registry.sync_directory(gen_dir)

        disk_stat = dst_disk.stat()
        allocated_mib = round((disk_stat.st_blocks * 512) / (1024 * 1024), 1)
        logical_gib = round(disk_stat.st_size / (1024 ** 3), 1)
        meta = {
            'version': 1,
            'generation': gen_id,
            'os': 'debian-13-arm64',
            'label': str(label)[:120],
            'logical_gib': logical_gib,
            'allocated_mib': allocated_mib,
            'efi_sha256': sha256_file(dst_efi),
            'published_at': datetime.now(timezone.utc).isoformat(),
            'features': dict(features or {
                'claude_desktop': True,
                'claude_cli': True,
                'chromium': True,
                'tint2': True,
                'lxterminal': True,
                'cjk_fonts': True,
            }),
        }
        registry.write_private(gen_dir / 'template.json', meta)

        # Atomically switch active pointer under state_lock so concurrent clones see one generation.
        with registry.state_lock(state_dir):
            registry.write_private(gdir / 'current.json', {
                'version': 1,
                'generation': gen_id,
                'published_at': meta['published_at'],
            })
        return meta
    except Exception:
        # Never delete gen_dir if current.json already points to it (e.g. fsync failed post-replace).
        cur_points_here = False
        try:
            cur = registry.read_private(gdir / 'current.json')
            cur_points_here = isinstance(cur, dict) and cur.get('generation') == gen_id
        except (ValueError, OSError):
            cur_points_here = True  # Fail safe: don't delete if pointer state is uncertain.
        if not cur_points_here:
            shutil.rmtree(gen_dir, ignore_errors=True)
        raise


def golden_status(state_dir: Path, *, source_dir: Path | None = None) -> dict:
    """Return read-only readiness summary for the Debian native VZ engine."""
    active = resolve_active_golden(state_dir)
    template_meta = active[2] if active is not None else None

    mihomo_path = cache_dir(state_dir) / 'mihomo-linux-arm64'
    mihomo_ready = False
    if mihomo_path.is_file() and not mihomo_path.is_symlink():
        try:
            rec = registry.read_private(cache_dir(state_dir) / 'mihomo-linux-arm64.json')
            mihomo_ready = bool(isinstance(rec, dict) and rec.get('version') == MIHOMO_LINUX_ARM64.version)
        except (ValueError, OSError):
            mihomo_ready = False

    helper_bin = debian_root(state_dir) / 'bin' / HELPER_NAME
    helper_ready = helper_bin.is_file() and not helper_bin.is_symlink() and os.access(helper_bin, os.X_OK)
    gvproxy = locate_gvproxy(state_dir, full_verify=False, require_executable=False)

    return {
        'golden_ready': bool(template_meta is not None),
        'template': template_meta,
        'helper_ready': helper_ready,
        'helper_source_present': bool(source_dir and (Path(source_dir) / HELPER_SOURCE).is_file()),
        'gvproxy_ready': gvproxy is not None,
        'mihomo_ready': mihomo_ready,
        'mihomo_version': MIHOMO_LINUX_ARM64.version,
        'debian_version': DEBIAN_13_IMAGE.version,
        'tart_required': False,
    }
