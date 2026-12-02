#!/usr/bin/env python3
"""Reproducible builder for the Gold Debian 13 ARM64 + Claude Desktop golden template.

Downloads (or verifies a locally staged) official Debian 13 genericcloud ARM64 image,
installs Openbox + TigerVNC + Chromium + tint2 + lxterminal + Noto CJK + official
Anthropic signed APT claude-desktop + Claude Code CLI inside an isolated VZ boot,
and publishes the resulting template to STATE_DIR/debian/golden/ via APFS CoW.

No import side effects; never touches ~/.tart/vms or host credentials.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
from pathlib import Path
import selectors
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

import debian_artifacts as artifacts
import managed_registry as registry

GUEST_MAC = '52:54:00:12:34:5e'


def ensure_debian_base_tar(state_dir: Path, *, staged_tar: Path | None = None) -> Path:
    cdir = artifacts.cache_dir(state_dir)
    registry.private_dir(cdir)
    target = cdir / artifacts.DEBIAN_13_IMAGE.filename
    if staged_tar is not None:
        src = registry.safe_path(Path(staged_tar), must_exist=True)
        if src.stat().st_size != artifacts.DEBIAN_13_IMAGE.size_bytes or artifacts.sha256_file(src) != artifacts.DEBIAN_13_IMAGE.sha256:
            raise artifacts.DebianArtifactError('debian_digest_mismatch', '本地 Debian 13 镜像校验和不匹配')
        if src.resolve() != target.resolve():
            shutil.copyfile(src, target)
            os.chmod(target, 0o600)
        return target

    if target.is_file() and not target.is_symlink():
        if target.stat().st_size == artifacts.DEBIAN_13_IMAGE.size_bytes and artifacts.sha256_file(target) == artifacts.DEBIAN_13_IMAGE.sha256:
            return target

    fd, tmp_name = tempfile.mkstemp(prefix='.debian13-', suffix='.tar.xz.part', dir=str(cdir))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        req = urllib.request.Request(artifacts.DEBIAN_13_IMAGE.url, headers={'User-Agent': 'GoldVMManager/1.6'})
        with urllib.request.urlopen(req, timeout=300) as resp, tmp_path.open('wb') as out:
            h = hashlib.sha256()
            total = 0
            while True:
                chunk = resp.read(512 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > artifacts.DEBIAN_13_IMAGE.size_bytes + 4096:
                    raise artifacts.DebianArtifactError('debian_size_exceeded', 'Debian 镜像下载体积超出预期')
                h.update(chunk)
                out.write(chunk)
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


def _make_builder_seed(seed_iso: Path, *, proxy_port: int | None) -> None:
    tmp = Path(tempfile.mkdtemp(prefix='gvm-deb-build-seed-', dir='/tmp'))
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
mount -t virtiofs gvm-out /mnt/gvm-out || true
exec > >(tee /mnt/gvm-out/build.log /dev/hvc0) 2>&1
export DEBIAN_FRONTEND=noninteractive
{proxy_lines}
cat <<'APTCFG' > /etc/apt/apt.conf.d/80gold-retries
Acquire::Retries "5";
Acquire::http::Timeout "30";
APTCFG

apt-get update -y
apt-get install -y --no-install-recommends \\
  ca-certificates curl gnupg dbus-x11 xauth x11-xserver-utils \\
  openbox tint2 lxterminal tigervnc-standalone-server \\
  chromium xdg-utils fonts-liberation fonts-dejavu-core fonts-noto-cjk \\
  libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libgbm1 libasound2t64 libgtk-3-0

# Verify Anthropic official Debian APT signing key fingerprint
mkdir -p /etc/apt/keyrings
curl -fsSL https://downloads.claude.ai/claude-desktop/apt/gpg.key -o /tmp/anthropic.asc
FPR="$(gpg --show-keys --with-colons /tmp/anthropic.asc | awk -F: '/^fpr:/ {{print $10; exit}}')"
if [ "$FPR" != "{artifacts.ANTHROPIC_APT_GPG_FPR}" ]; then
  echo "ERROR: Anthropic GPG fingerprint mismatch: $FPR"
  poweroff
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

apt-get update -y
apt-get install -y claude-desktop

id -u golduser >/dev/null 2>&1 || useradd -m -s /bin/bash golduser
su - golduser -c 'curl -fsSL https://claude.ai/install.sh | bash' || true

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
touch /mnt/gvm-out/BUILD_OK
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
) -> dict:
    tar_path = ensure_debian_base_tar(state_dir, staged_tar=staged_tar)
    helper_bin = artifacts.ensure_helper_binary(source_dir, artifacts.debian_root(state_dir) / 'bin')
    gvproxy_bin = artifacts.locate_gvproxy(state_dir)
    if gvproxy_bin is None:
        raise artifacts.DebianArtifactError('gvproxy_missing', '缺少已授权的 gvproxy-darwin 网络后端')

    work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir='/tmp'))
    os.chmod(work, 0o700)
    try:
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
        _make_builder_seed(seed_iso, proxy_port=proxy_port)

        gv_sock, api_sock, client_sock = work / 'gv.sock', work / 'api.sock', work / 'filter.sock'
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
            backend_sock.send(b'VFKT')
            backend_sock.setblocking(False)
            host_sock.setblocking(False)
            vm_fd = vm_sock.fileno()
            os.set_inheritable(vm_fd, True)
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
            while child.poll() is None and time.monotonic() < t_end:
                for key, _ in sel.select(timeout=0.05):
                    data, _, flags, _ = key.fileobj.recvmsg(4096)
                    if not data or (flags & socket.MSG_TRUNC):
                        continue
                    target = backend_sock if key.data == 'from_vm' else host_sock
                    try:
                        target.send(data)
                    except BlockingIOError:
                        pass
            if not (gvm_out / 'BUILD_OK').exists():
                raise artifacts.DebianArtifactError('golden_build_failed', 'Debian 13 母镜像构建未完成')
            return artifacts.import_golden_template(state_dir, disk, efi)
        finally:
            sel.close()
            for s in (host_sock, vm_sock, backend_sock):
                if s is not None:
                    s.close()
            if child and child.poll() is None:
                child.terminate()
                child.wait(timeout=10)
            if backend.poll() is None:
                backend.terminate()
                backend.wait(timeout=5)
            backend_log.close()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--debian-tar-xz', type=Path, default=None)
    ap.add_argument('--disk-gib', type=int, default=16)
    ap.add_argument('--proxy-port', type=int, default=None)
    args = ap.parse_args(argv)
    meta = build_golden_template(
        args.state_dir,
        args.source_dir,
        staged_tar=args.debian_tar_xz,
        disk_gib=args.disk_gib,
        proxy_port=args.proxy_port,
    )
    print(meta)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
