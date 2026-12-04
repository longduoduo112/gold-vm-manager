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
from datetime import datetime, timezone
import errno
import hashlib
import os
from pathlib import Path
import selectors
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

import debian_artifacts as artifacts
import managed_registry as registry

GUEST_MAC = '52:54:00:12:34:5e'


BUILD_STEPS = {
    'STEP=gui_deps': (55, '正在准备桌面和 Chromium'),
    'STEP=claude_desktop': (75, '正在准备 Claude Desktop 签名密钥和软件包'),
    'STEP=claude_cli': (88, '正在安装 Claude Code CLI 并清理缓存'),
}


def _guest_marker(path: Path) -> str:
    # The guest controls this directory. Only read small regular files.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ''
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ''
        return os.read(fd, 128).decode('ascii', errors='replace').strip()
    finally:
        os.close(fd)


def _guest_failure(path: Path) -> artifacts.DebianArtifactError:
    fields = _guest_marker(path).split()
    stages = {'setup': '初始化', 'gui_deps': '桌面依赖安装', 'signing_key': 'Anthropic 签名密钥下载或校验',
              'claude_desktop': 'Claude Desktop 软件包安装', 'claude_cli': 'Claude Code CLI 安装及收尾'}
    stage = stages.get(fields[0], '环境准备') if fields else '环境准备'
    code = fields[1] if len(fields) == 2 and fields[1].isascii() and fields[1].isdigit() else '未知'
    return artifacts.DebianArtifactError('golden_build_failed', f'{stage}失败（退出码 {code}）')


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _report_progress(
    status_file: Path | None,
    *,
    job_id: str,
    phase: str,
    progress: int,
    message: str,
    started_at: str,
    error: str | None = None,
) -> None:
    if status_file is None:
        return
    registry.write_private(status_file, {
        'version': 1,
        'job_id': job_id,
        'pid': os.getpid(),
        'phase': phase,
        'progress': max(0, min(100, int(progress))),
        'message': message,
        'started_at': started_at,
        'updated_at': _now_iso(),
        'error': error,
    })


def ensure_debian_base_tar(
    state_dir: Path,
    *,
    staged_tar: Path | None = None,
    proxy_port: int | None = None,
    progress_cb=None,
) -> Path:
    cdir = artifacts.cache_dir(state_dir)
    registry.private_dir(artifacts.debian_root(state_dir))
    registry.private_dir(cdir)
    target = cdir / artifacts.DEBIAN_13_IMAGE.filename
    if staged_tar is not None:
        try:
            return artifacts.copy_staged_verified(staged_tar, cdir, artifacts.DEBIAN_13_IMAGE)
        except artifacts.DebianArtifactError as exc:
            raise artifacts.DebianArtifactError('debian_digest_mismatch', str(exc)) from None

    if target.is_file() and not target.is_symlink():
        if target.stat().st_size == artifacts.DEBIAN_13_IMAGE.size_bytes and artifacts.sha256_file(target) == artifacts.DEBIAN_13_IMAGE.sha256:
            if callable(progress_cb):
                progress_cb('downloading_debian', 37, '已命中本地缓存且 SHA-256 校验通过的 Debian 13 官方镜像')
            return target

    fd, tmp_name = tempfile.mkstemp(prefix='.debian13-', suffix='.tar.xz.part', dir=str(cdir))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with artifacts.pinned_urlopen(artifacts.DEBIAN_13_IMAGE, timeout=300, proxy_port=proxy_port) as resp, tmp_path.open('wb') as out:
            h = hashlib.sha256()
            total = 0
            last_report = time.monotonic()
            last_total = 0
            while True:
                chunk = resp.read(512 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > artifacts.DEBIAN_13_IMAGE.size_bytes + 4096:
                    raise artifacts.DebianArtifactError('debian_size_exceeded', 'Debian 镜像下载体积超出预期')
                h.update(chunk)
                out.write(chunk)
                now = time.monotonic()
                if callable(progress_cb) and (now - last_report >= 1.5 or total == artifacts.DEBIAN_13_IMAGE.size_bytes):
                    fraction = min(1.0, total / artifacts.DEBIAN_13_IMAGE.size_bytes)
                    pct = 26 + int(11 * fraction)
                    speed = (total - last_total) / max(now - last_report, 0.001) / 1048576
                    mib = total / (1024 * 1024)
                    progress_cb('downloading_debian', pct, f'正在下载官方 Debian 13 ARM64 镜像（{fraction:.1%}，{mib:.1f} / {artifacts.DEBIAN_13_IMAGE.size_bytes / 1048576:.1f} MiB，{speed:.2f} MiB/s）')
                    last_report = now
                    last_total = total
            out.flush()
            os.fsync(out.fileno())
        if total != artifacts.DEBIAN_13_IMAGE.size_bytes or h.hexdigest() != artifacts.DEBIAN_13_IMAGE.sha256:
            raise artifacts.DebianArtifactError('debian_digest_mismatch', 'Debian 13 官方镜像校验和不匹配')
        os.chmod(tmp_path, 0o600)
        os.replace(str(tmp_path), str(target))
        return target
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _make_builder_seed(seed_iso: Path, *, work_root: Path, proxy_port: int | None) -> None:
    tmp = Path(tempfile.mkdtemp(prefix='seed-', dir=str(work_root)))
    os.chmod(tmp, 0o700)
    proxy_lines = ''
    if proxy_port:
        proxy_lines = (
            f'export http_proxy="http://192.168.127.254:{proxy_port}"\n'
            f'export https_proxy="http://192.168.127.254:{proxy_port}"\n'
            'export HTTP_PROXY="$http_proxy"\n'
            'export HTTPS_PROXY="$https_proxy"\n'
        )
    script = f"""#!/usr/bin/env bash
set -euo pipefail
mkdir -p /mnt/gvm-out
mount -t virtiofs gvm-out /mnt/gvm-out
exec > >(tee /mnt/gvm-out/build.log /dev/hvc0) 2>&1
# Notify the host even when cloud-init leaves the VM running after a failed command.
stage=setup
trap 'rc=$?; if ((rc)); then echo "$stage $rc" > /mnt/gvm-out/failed.tmp; mv /mnt/gvm-out/failed.tmp /mnt/gvm-out/failed; poweroff; fi' EXIT
export DEBIAN_FRONTEND=noninteractive
{proxy_lines}
cat <<'APTCFG' > /etc/apt/apt.conf.d/80gold-retries
Acquire::Retries "5";
Acquire::http::Timeout "30";
APTCFG

install_packages() {{
  apt-get -o APT::Status-Fd=3 install -y "$@" 3> >(while IFS=: read -r kind pkg pct rest; do
    if [[ $kind == dlstatus || $kind == pmstatus ]]; then
      echo "$stage $kind $pct" > /mnt/gvm-out/apt.tmp
      mv /mnt/gvm-out/apt.tmp /mnt/gvm-out/apt
    fi
  done)
}}

stage=gui_deps
echo "STEP=gui_deps" > /mnt/gvm-out/step.txt
apt-get update -y
install_packages --no-install-recommends \\
  ca-certificates curl gnupg dbus-x11 xauth x11-xserver-utils \\
  openbox tint2 lxterminal tigervnc-standalone-server tigervnc-tools \\
  {' '.join(artifacts.PINYIN_PACKAGES)} chromium xdg-utils fonts-liberation fonts-dejavu-core fonts-noto-cjk \\
  libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libgbm1 libasound2t64 libgtk-3-0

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
su - golduser -c 'curl -fsSL https://claude.ai/install.sh | bash'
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

apt-get clean
rm -rf /var/lib/apt/lists/*
sync
echo "OK" > /mnt/gvm-out/BUILD_OK
sync
poweroff
"""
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
            check=True, capture_output=True, text=True,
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
    status_file: Path | None = None,
    job_id: str = 'cli-build',
) -> dict:
    started_at = _now_iso()

    def report(phase: str, progress: int, message: str, error: str | None = None) -> None:
        _report_progress(
            status_file,
            job_id=job_id,
            phase=phase,
            progress=progress,
            message=message,
            started_at=started_at,
            error=error,
        )

    try:
        report('preparing_tools', 5, '正在编译并签名原生虚拟化引擎 GoldDebianVM')
        helper_bin = artifacts.ensure_helper_binary(source_dir, artifacts.debian_root(state_dir) / 'bin')

        report('preparing_tools', 12, '正在校验并准备 Red Hat 公证版 gvproxy 网络后端')
        gvproxy_bin = artifacts.ensure_debian_gvproxy(state_dir, allow_download=True)

        report('preparing_tools', 20, '正在下载并校验官方 Linux ARM64 Mihomo 核心')
        artifacts.ensure_mihomo_linux(state_dir, allow_download=True, proxy_port=proxy_port)

        report('downloading_debian', 26, '正在获取并校验官方 Debian 13 ARM64 镜像')
        tar_path = ensure_debian_base_tar(state_dir, staged_tar=staged_tar, proxy_port=proxy_port, progress_cb=report)

        # Canonical private 0700 workdir under STATE_DIR/debian/tmp (never symlinked /tmp!).
        work_base = artifacts.tmp_root(state_dir)
        work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir=str(work_base))).resolve(strict=True)
        os.chmod(work, 0o700)
        sock_dir: Path | None = None
        try:
            report('extracting_disk', 38, f'正在解压基础磁盘并调整容量至 {disk_gib} GiB')
            disk = work / 'disk.raw'
            efi = work / 'efi-vars.bin'
            gvm_out = work / 'out'
            gvm_out.mkdir(mode=0o700)
            with tarfile.open(tar_path, 'r:xz') as tf:
                member = next((m for m in tf.getmembers() if m.name.endswith('disk.raw')), None)
                if member is None:
                    raise artifacts.DebianArtifactError('missing_disk_raw', 'Debian 镜像归档中未找到 disk.raw')
                with tf.extractfile(member) as src, disk.open('wb') as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
            os.truncate(disk, disk_gib * 1024 ** 3)
            os.chmod(disk, 0o600)

            seed_iso = work / 'seed.iso'
            _make_builder_seed(seed_iso, work_root=work, proxy_port=proxy_port)

            # Use short /private/tmp socket dir so AF_UNIX sun_path stays well under Darwin's 104-byte cap!
            sock_dir = artifacts.short_socket_dir('gb-')
            gv_sock, api_sock, client_sock = sock_dir / 'gv.sock', sock_dir / 'api.sock', sock_dir / 'f.sock'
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
                 '--services', f'unix://{api_sock}', '--mtu', '1500'],
                stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
            )
            child = None
            host_sock = vm_sock = backend_sock = None
            sel = selectors.DefaultSelector()
            try:
                deadline = time.monotonic() + 15.0
                while not gv_sock.exists():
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
                report('installing_desktop_claude', 45, '正在启动隔离 VM 安装桌面环境、Chromium 与官方 Claude Desktop（约 4 分钟）')
                child = subprocess.Popen(
                    [str(helper_bin), '--disk', str(disk), '--seed-iso', str(seed_iso),
                     '--efi-vars', str(efi), '--mac', GUEST_MAC, '--cpus', '4', '--memory-mib', '4096',
                     '--net-fd', str(vm_fd), '--serial-log', str(work / 'serial.log'),
                     '--share', f'gvm-out:{gvm_out}:rw'],
                    pass_fds=(vm_fd,), stdin=subprocess.DEVNULL, close_fds=True,
                )
                vm_sock.close()
                vm_sock = None
                sel.register(host_sock, selectors.EVENT_READ, 'from_vm')
                sel.register(backend_sock, selectors.EVENT_READ, 'from_gv')
                t_end = time.monotonic() + 1200.0
                last_step = ''
                last_poll = time.monotonic() - 2
                received = 0
                failure_path = gvm_out / 'failed'
                while child.poll() is None and time.monotonic() < t_end:
                    step_file = gvm_out / 'step.txt'
                    now = time.monotonic()
                    if now - last_poll >= 1:
                        if failure_path.exists():
                            raise _guest_failure(failure_path)
                        cur = _guest_marker(step_file)
                        if cur in BUILD_STEPS:
                            pct, message = BUILD_STEPS[cur]
                            apt_file = gvm_out / 'apt'
                            if apt_file.is_file():
                                fields = _guest_marker(apt_file).split()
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
                        received = 0
                        last_poll = now
                    for key, _ in sel.select(timeout=0.05):
                        try:
                            data, _, flags, _ = key.fileobj.recvmsg(4096)
                        except BlockingIOError:
                            continue
                        if not data or (flags & socket.MSG_TRUNC):
                            continue
                        target = backend_sock if key.data == 'from_vm' else host_sock
                        try:
                            sent = target.send(data)
                            if key.data == 'from_gv':
                                received += sent
                        except OSError as exc:
                            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                pass
                            else:
                                raise

                # Require BOTH clean guest poweroff (returncode == 0) AND post-sync BUILD_OK!
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=15)
                    raise artifacts.DebianArtifactError('golden_build_timeout', 'Debian 13 母镜像构建超时，未发布不完整磁盘')
                if failure_path.exists():
                    raise _guest_failure(failure_path)
                if child.returncode != 0 or not (gvm_out / 'BUILD_OK').is_file():
                    raise artifacts.DebianArtifactError('golden_build_failed', 'Debian 13 母镜像构建未正常完成，已保留上一代模板')

                report('importing_golden', 95, '正在发布新代际 Debian 13 母镜像并原子切换')
                meta = artifacts.import_golden_template(state_dir, disk, efi)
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
        finally:
            if sock_dir is not None:
                shutil.rmtree(sock_dir, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)
    except Exception as exc:
        msg = str(exc) if isinstance(exc, artifacts.DebianArtifactError) else f'母镜像构建失败：{type(exc).__name__}'
        report('failed', 0, msg, error=getattr(exc, 'code', type(exc).__name__))
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--debian-tar-xz', type=Path, default=None)
    ap.add_argument('--disk-gib', type=int, default=16)
    ap.add_argument('--proxy-port', type=int, default=None)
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
