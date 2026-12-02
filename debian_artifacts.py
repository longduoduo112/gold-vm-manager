"""Pinned artifact verification, Swift helper build, and golden template management
for the native Debian 13 ARM64 Virtualization.framework engine.

No import side effects; Python 3.9+ stdlib only.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import urllib.request

import managed_registry as registry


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


DEBIAN_13_IMAGE = PinnedArtifact(
    key='debian-13-genericcloud-arm64',
    version='13-trixie-2026',
    url='https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.tar.xz',
    size_bytes=219750512,
    sha256='456dce80d4fa7e45479f5a5ea6a9abeeded45bdfb12fefdeb1bc1aa8c9b76926',
    filename='debian-13-genericcloud-arm64.tar.xz',
)

MIHOMO_LINUX_ARM64 = PinnedArtifact(
    key='mihomo-linux-arm64',
    version='v1.19.34',
    url='https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-arm64-v1.19.34.gz',
    size_bytes=20684679,
    sha256='daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f',
    filename='mihomo-linux-arm64-v1.19.34.gz',
)

ANTHROPIC_APT_GPG_FPR = '31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE'
HELPER_NAME = 'GoldDebianVM'
HELPER_SOURCE = 'GoldDebianVM.swift'
HELPER_ENTITLEMENTS = 'CleanVMInstaller.entitlements.plist'


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def _verify_regular_owned(path: Path, *, executable: bool = False) -> os.stat_result:
    registry.safe_path(path, must_exist=True)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise DebianArtifactError('unsafe_file', '文件权限或归属不符合安全要求')
    if executable and not (info.st_mode & stat.S_IXUSR):
        raise DebianArtifactError('not_executable', '目标可执行文件缺少运行权限')
    return info


def helper_receipt_path(build_dir: Path) -> Path:
    return build_dir / (HELPER_NAME + '.receipt.json')


def ensure_helper_binary(source_dir: Path, build_dir: Path) -> Path:
    """Compile and ad-hoc sign GoldDebianVM.swift with Virtualization entitlement.

    Reuses a cached binary only when both source SHA-256 and binary SHA-256 match
    the private receipt and the virtualization entitlement verifies.
    """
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


def _has_quarantine(path: Path) -> bool:
    try:
        res = subprocess.run(
            ['/usr/bin/xattr', '-p', 'com.apple.quarantine', str(path)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=False,
        )
        return res.returncode == 0
    except OSError:
        return False


def locate_gvproxy(state_dir: Path) -> Path | None:
    """Locate an owned, non-symlinked, executable gvproxy-darwin binary under state_dir.

    Prefers binaries under state_dir/tools/ or existing authorized state_dir/environments/*/
    without removing quarantine attributes or invoking downloads.
    """
    state_dir = Path(state_dir)
    if not state_dir.is_dir():
        return None
    candidates: list[Path] = []
    tools_dir = state_dir / 'tools'
    if tools_dir.is_dir() and not tools_dir.is_symlink():
        for entry in sorted(tools_dir.glob('**/gvproxy-darwin')):
            candidates.append(entry)
    envs_dir = state_dir / 'environments'
    if envs_dir.is_dir() and not envs_dir.is_symlink():
        for entry in sorted(envs_dir.glob('*/gvproxy-darwin')):
            candidates.append(entry)

    fallback: Path | None = None
    for candidate in candidates:
        try:
            _verify_regular_owned(candidate, executable=True)
        except (ValueError, OSError, DebianArtifactError):
            continue
        if not _has_quarantine(candidate):
            return candidate
        if fallback is None:
            fallback = candidate
    return fallback


def debian_root(state_dir: Path) -> Path:
    return Path(state_dir) / 'debian'


def golden_dir(state_dir: Path) -> Path:
    return debian_root(state_dir) / 'golden'


def cache_dir(state_dir: Path) -> Path:
    return debian_root(state_dir) / 'cache'


def ensure_mihomo_linux(
    state_dir: Path,
    *,
    allow_download: bool = False,
    staged_gz: Path | None = None,
) -> Path:
    """Verify and unpack the pinned official Mihomo Linux ARM64 binary.

    When staged_gz is provided, verifies its exact byte size and SHA-256 without
    performing network I/O. Network download happens only when allow_download=True.
    """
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
        src = registry.safe_path(Path(staged_gz), must_exist=True)
        if src.stat().st_size != MIHOMO_LINUX_ARM64.size_bytes or sha256_file(src) != MIHOMO_LINUX_ARM64.sha256:
            raise DebianArtifactError('mihomo_digest_mismatch', '本地 Mihomo 压缩包校验和不匹配')
        shutil.copyfile(src, archive)
        os.chmod(archive, 0o600)
    elif not (archive.is_file() and not archive.is_symlink()
              and archive.stat().st_size == MIHOMO_LINUX_ARM64.size_bytes
              and sha256_file(archive) == MIHOMO_LINUX_ARM64.sha256):
        if not allow_download:
            raise DebianArtifactError('mihomo_missing', '缺少已校验的 Linux ARM64 Mihomo 核心文件')
        fd, tmp_name = tempfile.mkstemp(prefix='.mihomo-', suffix='.gz.part', dir=str(cdir))
        os.close(fd)
        tmp_gz = Path(tmp_name)
        try:
            req = urllib.request.Request(MIHOMO_LINUX_ARM64.url, headers={'User-Agent': 'GoldVMManager/1.6'})
            with urllib.request.urlopen(req, timeout=120) as resp, tmp_gz.open('wb') as out:
                h = hashlib.sha256()
                total = 0
                while True:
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


def apfs_clone_file(src: Path, dst: Path) -> None:
    """Copy a disk image using APFS copy-on-write (cp -c) with safe fallback."""
    src = registry.safe_path(src, must_exist=True)
    registry.safe_path(dst, must_exist=False)
    res = subprocess.run(
        ['/bin/cp', '-c', str(src), str(dst)],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
    )
    if res.returncode != 0:
        shutil.copyfile(src, dst)
    os.chmod(dst, 0o600)


def import_golden_template(
    state_dir: Path,
    source_disk: Path,
    source_efi: Path,
    *,
    label: str = 'Debian 13 ARM64 + Claude Desktop + Chromium',
    features: dict | None = None,
) -> dict:
    """Import an already-built golden disk.raw + efi-vars.bin via instant APFS CoW."""
    src_disk = registry.safe_path(Path(source_disk), must_exist=True)
    src_efi = registry.safe_path(Path(source_efi), must_exist=True)
    if not src_disk.is_file() or src_disk.stat().st_size < 512 * 1024 * 1024:
        raise DebianArtifactError('invalid_golden_disk', '母镜像磁盘文件无效或过小')
    if not src_efi.is_file() or src_efi.stat().st_size < 4096:
        raise DebianArtifactError('invalid_golden_efi', '母镜像 EFI 变量文件无效')

    gdir = golden_dir(state_dir)
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(gdir)
    dst_disk = gdir / 'disk.raw'
    dst_efi = gdir / 'efi-vars.bin'

    tmp_disk = gdir / '.disk.raw.pending'
    tmp_efi = gdir / '.efi-vars.bin.pending'
    for stale in (tmp_disk, tmp_efi):
        if stale.exists():
            stale.unlink()
    try:
        apfs_clone_file(src_disk, tmp_disk)
        shutil.copyfile(src_efi, tmp_efi)
        os.chmod(tmp_efi, 0o600)
        os.replace(str(tmp_disk), str(dst_disk))
        os.replace(str(tmp_efi), str(dst_efi))
        registry.sync_directory(gdir)
        disk_stat = dst_disk.stat()
        allocated_mib = round((disk_stat.st_blocks * 512) / (1024 * 1024), 1)
        logical_gib = round(disk_stat.st_size / (1024 ** 3), 1)
        meta = {
            'version': 1,
            'os': 'debian-13-arm64',
            'label': str(label)[:120],
            'logical_gib': logical_gib,
            'allocated_mib': allocated_mib,
            'efi_sha256': sha256_file(dst_efi),
            'features': dict(features or {
                'claude_desktop': True,
                'claude_cli': True,
                'chromium': True,
                'tint2': True,
                'lxterminal': True,
                'cjk_fonts': True,
            }),
        }
        registry.write_private(gdir / 'template.json', meta)
        return meta
    finally:
        for stale in (tmp_disk, tmp_efi):
            if stale.exists():
                try:
                    stale.unlink()
                except OSError:
                    pass


def golden_status(state_dir: Path, *, source_dir: Path | None = None) -> dict:
    """Return read-only readiness summary for the Debian native VZ engine."""
    gdir = golden_dir(state_dir)
    disk = gdir / 'disk.raw'
    efi = gdir / 'efi-vars.bin'
    template_meta = None
    if disk.is_file() and efi.is_file():
        try:
            template_meta = registry.read_private(gdir / 'template.json')
        except (ValueError, OSError):
            template_meta = None
        if template_meta is None:
            st = disk.stat()
            template_meta = {
                'version': 1,
                'os': 'debian-13-arm64',
                'label': 'Debian 13 ARM64',
                'logical_gib': round(st.st_size / (1024 ** 3), 1),
                'allocated_mib': round((st.st_blocks * 512) / (1024 * 1024), 1),
                'features': {},
            }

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
    gvproxy = locate_gvproxy(state_dir)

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
