#!/usr/bin/env python3
"""Per-VM protected launcher for native Debian 13 ARM64 VMs.

Runs Red Hat verified gvproxy + DebianPacketPolicy (atop unmodified packet_policy.py)
+ GoldDebianVM (Apple Virtualization.framework) with zero Tart dependency.
Never writes VNC secrets into 0755 scripts or guest login passwords, never auto-kills
on graceful SIGUSR2 shutdown, and never falls back to host networking.
"""
from __future__ import annotations

import argparse
import base64
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Iterable

import debian_artifacts as artifacts
import debian_policy
import debian_registry as dreg
import managed_registry as registry

GUEST_IP = '192.168.127.2'
GATEWAY_IP = '192.168.127.1'
HOST_IP = '192.168.127.254'
GATEWAY_MAC = '5a:94:ef:e4:0c:dd'
GUEST_VNC_PORT = 5901
GUEST_MIHOMO_PORT = 7890

RUN_LOCK_MAX_ATTEMPTS = 20
RUN_LOCK_RETRY_DELAY = 0.1
ACPI_RETRY_INTERVAL_SECONDS = 20.0
ACPI_MAX_RETRIES = 5
MAX_FRAMES_PER_POLL = 64
STATUS_FLUSH_INTERVAL_SECONDS = 10.0
IME_WAIT_MAX_SECONDS = 300
_TZ_RE = re.compile(r'^[A-Za-z0-9_+/-]{1,64}$')


class LauncherError(RuntimeError):
    """Fail-closed launcher error carrying a stable machine-readable error_type."""

    def __init__(self, error_type: str, message: str) -> None:
        super().__init__(message)
        self.error_type = error_type


class _AcpiShutdownTracker:
    """Tracks initial ACPI SIGUSR2 delivery and bounded periodic retries."""

    def __init__(
        self,
        *,
        interval: float = ACPI_RETRY_INTERVAL_SECONDS,
        max_retries: int = ACPI_MAX_RETRIES,
    ) -> None:
        self.interval = float(interval)
        self.max_retries = int(max_retries)
        self.sent_initial = False
        self.retry_count = 0
        self.last_sent = 0.0

    def step(self, *, graceful_requested: bool, vm_ready: bool, child_alive: bool, now: float) -> bool:
        """Return True if SIGUSR2 should be sent right now."""
        if not graceful_requested or not vm_ready or not child_alive:
            return False
        if not self.sent_initial:
            self.sent_initial = True
            self.last_sent = now
            return True
        if self.retry_count < self.max_retries and (now - self.last_sent) >= self.interval:
            self.retry_count += 1
            self.last_sent = now
            return True
        return False


def _acquire_run_lock(
    lock_path: Path,
    *,
    max_attempts: int = RUN_LOCK_MAX_ATTEMPTS,
    retry_delay: float = RUN_LOCK_RETRY_DELAY,
) -> int | None:
    """Acquire exclusive run.lock with bounded short backoff to avoid status-poll races."""
    if lock_path.is_symlink():
        raise RuntimeError('Refusing symlinked run.lock')
    lock_fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    for attempt in range(max(1, int(max_attempts))):
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return lock_fd
        except BlockingIOError:
            if attempt + 1 < max_attempts:
                time.sleep(retry_delay)
    os.close(lock_fd)
    return None


def _secure_unlink(path: Path | None) -> bool:
    """Best-effort overwrite + unlink of a staged secret file."""
    if path is None:
        return False
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return False
    if stat.S_ISREG(info.st_mode) and not path.is_symlink():
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_NOFOLLOW)
            try:
                size = min(info.st_size, 1024 * 1024)
                if size > 0:
                    os.write(fd, b'\x00' * size)
                    os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass
    try:
        path.unlink()
        return True
    except OSError:
        return False


def _cleanup_stage_secrets(paths: Iterable[Path | None]) -> int:
    removed = 0
    for p in paths:
        if _secure_unlink(p):
            removed += 1
    return removed


def _cleanup_stale_run_dirs(work_base: Path, vm_id: str, *, exclude: Path | None = None) -> int:
    """Remove unlocked stale run-<vm_id[:8]>-* directories for the same VM."""
    removed = 0
    if not work_base.is_dir() or work_base.is_symlink():
        return 0
    uid = os.getuid()
    prefix = f'run-{vm_id[:8]}-'
    for entry in sorted(work_base.glob(prefix + '*')):
        if exclude is not None and entry == exclude:
            continue
        try:
            info = entry.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid:
            continue
        dir_lock = entry / '.run.lock'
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


def _detect_host_timezone(localtime_path: Path = Path('/etc/localtime')) -> str | None:
    """Resolve host /etc/localtime symlink to a validated IANA timezone string."""
    try:
        resolved = os.path.realpath(str(localtime_path))
    except OSError:
        return None
    marker = 'zoneinfo/'
    idx = resolved.rfind(marker)
    if idx < 0:
        return None
    tz = resolved[idx + len(marker):].strip('/')
    if not tz or '..' in tz.split('/') or not _TZ_RE.fullmatch(tz):
        return None
    return tz


def _check_gvproxy_vnc_listener(gvproxy_pid: int, vnc_port: int) -> str:
    """Verify 127.0.0.1:<vnc_port> LISTEN ownership via lsof.

    Returns 'owned', 'in_use_by_other', 'not_listening', or 'unverified'.
    """
    lsof_bin = '/usr/sbin/lsof' if Path('/usr/sbin/lsof').exists() else shutil.which('lsof')
    if not lsof_bin:
        return 'unverified'
    try:
        own_res = subprocess.run(
            [lsof_bin, '-nP', '-a', '-p', str(gvproxy_pid),
             f'-iTCP@127.0.0.1:{vnc_port}', '-sTCP:LISTEN', '-Fn'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 'unverified'
    if own_res.returncode == 0 and f'n127.0.0.1:{vnc_port}' in own_res.stdout.splitlines():
        return 'owned'

    try:
        any_res = subprocess.run(
            [lsof_bin, '-nP', f'-iTCP@127.0.0.1:{vnc_port}', '-sTCP:LISTEN', '-Fp'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 'unverified'
    if any_res.returncode == 0:
        for line in any_res.stdout.splitlines():
            if line.startswith('p') and line[1:].isdigit() and int(line[1:]) != gvproxy_pid:
                return 'in_use_by_other'
    return 'not_listening'


def _scan_serial_for_mihomo_failure(serial_log: Path, offset: int) -> tuple[int, str | None]:
    """Incrementally scan serial.log for GOLD_MIHOMO_FAILED lines."""
    try:
        fd = os.open(str(serial_log), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return offset, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= offset:
            return offset, None
        os.lseek(fd, offset, os.SEEK_SET)
        chunk = os.read(fd, 65536)
        new_offset = offset + len(chunk)
    finally:
        os.close(fd)
    text = chunk.decode('utf-8', errors='replace')
    for line in text.splitlines():
        if 'GOLD_MIHOMO_FAILED:' in line:
            detail = line.split('GOLD_MIHOMO_FAILED:', 1)[1].strip()
            return new_offset, (detail[:200] or 'mihomo failed to start')
    return new_offset, None


def _probe_rfb(port: int, timeout: float = 0.8) -> str | None:
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(32)
            if banner.startswith(b'RFB '):
                return banner.decode('ascii', errors='replace').strip()
    except OSError:
        return None
    return None


def _build_guest_boot_script(
    *,
    network_mode: str,
    share_mounts: list[tuple[str, str, bool]],
    host_timezone: str | None = None,
    host_utc_epoch: int | None = None,
) -> str:
    """Return a secret-free bash boot script injected via cloud-init seed ISO.

    VNC credentials are NEVER embedded here and golduser's login password is NEVER set.
    The VNC secret is injected via a dedicated 0700/0600 read-only VirtioFS share
    (gvm-vnc), consumed by vncpasswd -f, and immediately unmounted.
    """
    mount_lines = ['mkdir -p /mnt/shared']
    for tag, name, read_only in share_mounts:
        safe_dest = '/mnt/shared/' + name.replace('/', '_')
        opts = 'ro' if read_only else 'rw'
        q_dest = shlex.quote(safe_dest)
        q_tag = shlex.quote(tag)
        mount_lines.append(
            f'mkdir -p {q_dest} && mount -t virtiofs -o {opts} {q_tag} {q_dest} 2>/dev/null || true'
        )
    mount_block = '\n'.join(mount_lines)

    if network_mode == 'protected':
        vpn_block = f"""
# Start per-VM Mihomo core from read-only VirtioFS share gvm-vpn
mkdir -p /run/gold-vpn /etc/mihomo
chmod 0700 /run/gold-vpn /etc/mihomo
mount -t virtiofs -o ro gvm-vpn /run/gold-vpn 2>/dev/null || true
if [ -x /run/gold-vpn/mihomo ] && [ -f /run/gold-vpn/config.yaml ]; then
  install -m 0755 /run/gold-vpn/mihomo /usr/local/bin/mihomo
  install -m 0600 /run/gold-vpn/config.yaml /etc/mihomo/config.yaml
  umount /run/gold-vpn 2>/dev/null || true
  modprobe tun 2>/dev/null || true
  pkill -x mihomo 2>/dev/null || true
  nohup /usr/local/bin/mihomo -d /etc/mihomo -f /etc/mihomo/config.yaml >/var/log/mihomo-gold.log 2>&1 &
  mihomo_pid=$!
  sleep 1
  if ! kill -0 "$mihomo_pid" 2>/dev/null; then
    echo "GOLD_MIHOMO_FAILED: mihomo exited immediately" > /dev/hvc0 2>/dev/null || true
  fi
else
  umount /run/gold-vpn 2>/dev/null || true
  echo "GOLD_MIHOMO_FAILED: missing mihomo binary or config.yaml" > /dev/hvc0 2>/dev/null || true
fi
export http_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"
export https_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"
export HTTP_PROXY="$http_proxy"
export HTTPS_PROXY="$https_proxy"
export ALL_PROXY="socks5h://127.0.0.1:{GUEST_MIHOMO_PORT}"
# Older templates acquire the desktop input method through the guest proxy.
ime_packages=({' '.join(artifacts.PINYIN_PACKAGES)})
if ! dpkg-query -W -f='${{db:Status-Status}}\\n' "${{ime_packages[@]}}" 2>/dev/null | grep -xc installed | grep -qx "${{#ime_packages[@]}}"; then
  touch /run/gold-ime-preparing
  (
    trap 'rm -f /run/gold-ime-preparing' EXIT
    export DEBIAN_FRONTEND=noninteractive
    apt_opts=(-o "Acquire::http::Proxy=$http_proxy" -o "Acquire::https::Proxy=$https_proxy"
              -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o DPkg::Lock::Timeout=60)
    apt-get "${{apt_opts[@]}}" update && apt-get "${{apt_opts[@]}}" install -y --no-install-recommends "${{ime_packages[@]}}"
  ) >/var/log/gold-ime-install.log 2>&1 &
fi
# Detect the public exit through the same explicit proxy the desktop uses.
# Start independently so a slow geolocation service cannot delay VNC.
(
  lookup() {{
    curl --disable --fail --silent --show-error --noproxy '' --proxy "$https_proxy" \\
      --connect-timeout 5 --max-time 12 --max-filesize 4096 "$1"
  }}
  for delay in 0 5 30 120; do
    sleep "$delay"
    zone=$(lookup https://ipapi.co/timezone/) || zone=''
    if ! [[ "$zone" =~ ^[A-Za-z0-9_+/-]+$ ]]; then
      zone=$(lookup 'https://ipwho.is/?fields=success,timezone.id' | \\
        python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["timezone"]["id"] if d["success"] else "")') || continue
    fi
    [[ "$zone" =~ ^[A-Za-z0-9_+/-]+$ ]] || continue
    timedatectl list-timezones | grep -Fx -- "$zone" >/dev/null || continue
    timedatectl set-timezone "$zone" || continue
    actual=$(timedatectl show --property=Timezone --value)
    if [[ "$actual" == "$zone" ]]; then
      echo "gold-vpn-timezone: applied $actual" > /dev/hvc0
      exit 0
    fi
  done
  echo "gold-vpn-timezone: could not synchronize via proxy" > /dev/hvc0
) </dev/null >/var/log/gold-vpn-timezone.log 2>&1 &
cat <<'WRAP' > /usr/local/bin/gold-browser
#!/usr/bin/env bash
exec /usr/bin/chromium --no-sandbox --disable-gpu --password-store=basic --no-first-run --no-default-browser-check --proxy-server="http://127.0.0.1:{GUEST_MIHOMO_PORT}" "$@"
WRAP
chmod 0755 /usr/local/bin/gold-browser
"""
        proxy_exports = (
            f'  export http_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export https_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export HTTP_PROXY="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export HTTPS_PROXY="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export ALL_PROXY="socks5h://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
        )
    else:
        epoch = int(host_utc_epoch) if isinstance(host_utc_epoch, int) and host_utc_epoch > 0 else int(time.time())
        offline_clock_lines = [
            f"date -u -s '@{epoch}' >/dev/null 2>&1 || true",
        ]
        if (
            isinstance(host_timezone, str)
            and host_timezone
            and '..' not in host_timezone.split('/')
            and _TZ_RE.fullmatch(host_timezone)
        ):
            q_tz = shlex.quote(host_timezone)
            offline_clock_lines.append(
                f'if timedatectl list-timezones 2>/dev/null | grep -Fx -- {q_tz} >/dev/null; then '
                f'timedatectl set-timezone {q_tz} 2>/dev/null || true; fi'
            )
        offline_clock_block = '\n'.join(offline_clock_lines)
        vpn_block = f"""
# Offline sandbox mode: no external egress and no host proxy forwarding.
pkill -x mihomo 2>/dev/null || true
{offline_clock_block}
cat <<'WRAP' > /usr/local/bin/gold-browser
#!/usr/bin/env bash
exec /usr/bin/chromium --no-sandbox --disable-gpu --password-store=basic --no-first-run --no-default-browser-check "$@"
WRAP
chmod 0755 /usr/local/bin/gold-browser
"""
        proxy_exports = ''

    return f"""#!/usr/bin/env bash
set -u
{mount_block}
{vpn_block}

# Provision VNC-only secret from private 0700 VirtioFS share gvm-vnc and unmount immediately.
mkdir -p /run/gold-vnc /home/golduser/.vnc /home/golduser/.config/openbox
chmod 0700 /run/gold-vnc /home/golduser/.vnc
mount -t virtiofs -o ro gvm-vnc /run/gold-vnc 2>/dev/null || true
if [ -f /run/gold-vnc/vnc-pass ]; then
  vncpasswd -f < /run/gold-vnc/vnc-pass > /home/golduser/.vnc/passwd
  chown -R golduser:golduser /home/golduser/.vnc /home/golduser/.config
  chmod 0600 /home/golduser/.vnc/passwd
fi
umount /run/gold-vnc 2>/dev/null || true
rmdir /run/gold-vnc 2>/dev/null || true

pkill -f Xtigervnc 2>/dev/null || true
su - golduser -c '
  cat <<'"'"'OBMENU'"'"' > "$HOME/.config/openbox/menu.xml"
<?xml version="1.0" encoding="UTF-8"?>
<openbox_menu xmlns="http://openbox.org/3.4/menu">
  <menu id="root-menu" label="Gold Debian">
    <menu id="client-list-combined-menu" />
    <separator />
    <item label="启动 Claude Desktop">
      <action name="Execute"><command>claude-desktop --no-sandbox --disable-gpu --password-store=basic</command></action>
    </item>
    <item label="打开 Chromium 浏览器">
      <action name="Execute"><command>/usr/local/bin/gold-browser</command></action>
    </item>
    <item label="切换中英文输入（Ctrl + ;）">
      <action name="Execute"><command>fcitx5-remote -t</command></action>
    </item>
    <item label="打开终端 (lxterminal)">
      <action name="Execute"><command>lxterminal</command></action>
    </item>
  </menu>
</openbox_menu>
OBMENU
  export DISPLAY=:1
  export XMODIFIERS=@im=fcitx GTK_IM_MODULE=fcitx QT_IM_MODULE=fcitx
  export LC_CTYPE=C.UTF-8
  ime_dir="$HOME/.config/fcitx5"
  mkdir -p "$ime_dir"
  if [ ! -e "$ime_dir/profile" ]; then
    cat > "$ime_dir/profile" <<PROFILE
[Groups/0]
Name=Default
Default Layout=us
DefaultIM=pinyin

[Groups/0/Items/0]
Name=keyboard-us

[Groups/0/Items/1]
Name=pinyin

[GroupOrder]
0=Default
PROFILE
  fi
  if [ ! -e "$ime_dir/config" ]; then
    cat > "$ime_dir/config" <<CONFIG
[Behavior]
ActiveByDefault=True

[Hotkey/TriggerKeys]
0=Control+space
1=Control+semicolon
CONFIG
  fi
{proxy_exports}  export BROWSER=/usr/local/bin/gold-browser
  Xtigervnc :1 -SecurityTypes VncAuth -PasswordFile "$HOME/.vnc/passwd" -BlacklistThreshold=0 -localhost no -geometry 1440x900 -dpi 96 >/tmp/vnc.log 2>&1 &
  sleep 1.2
  eval "$(dbus-launch --sh-syntax)"
  xdg-mime default gold-browser.desktop x-scheme-handler/http x-scheme-handler/https 2>/dev/null || true
  xsetroot -solid "#1c1c1e" 2>/dev/null || true
  openbox >/tmp/openbox.log 2>&1 &
  sleep 0.8
  tint2 >/tmp/tint2.log 2>&1 &
  ime_wait=0
  while [ -e /run/gold-ime-preparing ] && [ "$ime_wait" -lt {IME_WAIT_MAX_SECONDS} ]; do
    sleep 1
    ime_wait=$((ime_wait + 1))
  done
  if [ -e /run/gold-ime-preparing ]; then
    echo "gold-ime: timed out waiting for IME install after {IME_WAIT_MAX_SECONDS}s" > /dev/hvc0 2>/dev/null || true
  fi
  if command -v fcitx5 >/dev/null; then
    fcitx5 -d >/tmp/gold-ime-session.log 2>&1
  fi
  claude-desktop --no-sandbox --disable-gpu --password-store=basic >/tmp/claude-desk.log 2>&1 &
' >/dev/null 2>&1 &
"""


def build_seed_iso(
    seed_iso: Path,
    *,
    work_root: Path,
    instance_id: str,
    hostname: str,
    boot_script: str,
    timezone: str | None = None,
) -> None:
    tmp = Path(tempfile.mkdtemp(prefix='seed-', dir=str(work_root)))
    os.chmod(tmp, 0o700)
    try:
        (tmp / 'meta-data').write_text(
            f'instance-id: {instance_id}\nlocal-hostname: {hostname}\n',
            encoding='utf-8',
        )
        b64 = base64.b64encode(boot_script.encode('utf-8')).decode('ascii')
        tz_line = ''
        if (
            isinstance(timezone, str)
            and timezone
            and '..' not in timezone.split('/')
            and _TZ_RE.fullmatch(timezone)
        ):
            tz_line = f'timezone: {timezone}\n'
        user_data = (
            '#cloud-config\n'
            f'{tz_line}'
            'write_files:\n'
            '  - path: /usr/local/bin/gold-start-gui.sh\n'
            "    permissions: '0755'\n"
            '    encoding: b64\n'
            f'    content: {b64}\n'
            'runcmd:\n'
            '  - [bash, /usr/local/bin/gold-start-gui.sh]\n'
        )
        (tmp / 'user-data').write_text(user_data, encoding='utf-8')
        res = subprocess.run(
            ['/usr/bin/hdiutil', 'makehybrid', '-iso', '-joliet',
             '-default-volume-name', 'cidata', '-o', str(seed_iso), str(tmp)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
        )
        if res.returncode != 0:
            raise RuntimeError('Failed to build cloud-init seed ISO')
        os.chmod(seed_iso, 0o600)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _offline_policy(guest_mac: str) -> debian_policy.DebianPacketPolicy:
    """First-class zero-egress Debian policy constructed with no external endpoints."""
    return debian_policy.DebianPacketPolicy(
        guest_mac,
        (),
        vnc_port=GUEST_VNC_PORT,
        offline=True,
        guest_ip=GUEST_IP,
        gateway_ip=GATEWAY_IP,
        gateway_mac=GATEWAY_MAC,
    )


def _write_status(vdir: Path, payload: dict) -> None:
    registry.write_private(vdir / 'status.json', payload)


def _stop_proc(proc: subprocess.Popen | None, signum: int = signal.SIGTERM, timeout: float = 12.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.send_signal(signum)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    except ProcessLookupError:
        pass


def run_vm(
    *,
    state_dir: Path,
    source_dir: Path,
    vm_id: str,
    network_mode: str,
    self_test: bool = False,
) -> int:
    os.umask(0o077)
    vdir = dreg.vm_dir(state_dir, vm_id)
    registry.safe_path(vdir, must_exist=True)

    # NEW-L-1: Acquire exclusive run.lock with short backoff retry (up to 2s) to avoid status-poll races.
    lock_fd = _acquire_run_lock(vdir / 'run.lock')
    if lock_fd is None:
        print('Debian VM is already running', file=sys.stderr, flush=True)
        return 3

    force_stop = False
    graceful_requested = False
    user_requested_stop = False
    prev_sigterm = prev_sigint = prev_sigusr2 = None
    installed_signals = False

    def _on_signal(signum: int, _frame: object) -> None:
        nonlocal force_stop, graceful_requested, user_requested_stop
        if signum == signal.SIGUSR2:
            graceful_requested = True
            user_requested_stop = True
        else:
            force_stop = True
            user_requested_stop = True

    # NEW-L-3: Register signal handlers IMMEDIATELY after acquiring run.lock (before ensure_helper_binary).
    if threading.current_thread() is threading.main_thread():
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_sigusr2 = signal.getsignal(signal.SIGUSR2)
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGUSR2, _on_signal)
        installed_signals = True

    status: dict = {
        'version': 1,
        'vm_id': vm_id,
        'state': 'starting',
        'network_mode': network_mode,
        'network_protected': True,
        'launcher_pid': os.getpid(),
        'vm_pid': None,
        'gvproxy_pid': None,
        'gvproxy_config': None,
        'vnc_port': None,
        'vnc_ready': False,
        'started_unix': time.time(),
        'active_shares': [],
        'packet_stats': {},
        'exit_code': None,
    }
    _write_status(vdir, status)

    policy: debian_policy.DebianPacketPolicy | None = None
    backend: subprocess.Popen | None = None
    child: subprocess.Popen | None = None
    host_sock = vm_sock = backend_sock = None
    backend_log = None
    run_dir: Path | None = None
    run_dir_lock_fd: int | None = None
    sock_dir: Path | None = None
    sel = selectors.DefaultSelector()
    probe_stop = threading.Event()
    vnc_verified = threading.Event()
    vnc_pass_file: Path | None = None
    vpn_config_file: Path | None = None

    try:
        # M-3: Sweep unlocked stale run-<vm_id[:8]>-* directories for this VM after holding run.lock.
        work_base = artifacts.tmp_root(state_dir)
        _cleanup_stale_run_dirs(work_base, vm_id)

        if force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        config = registry.read_private(vdir / 'config.json')
        if not isinstance(config, dict) or config.get('vm_id') != vm_id:
            raise RuntimeError('Invalid Debian VM config.json')

        mac = str(config['mac'])
        vnc_port = int(config['vnc_port'])
        cpus = int(config['cpus'])
        memory_mib = int(config['memory_gib']) * 1024
        status['vnc_port'] = vnc_port
        vnc_password = dreg.read_vnc_password(state_dir, vm_id)

        helper_bin = artifacts.ensure_helper_binary(source_dir, artifacts.debian_root(state_dir) / 'bin')
        if force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        gvproxy_bin = artifacts.ensure_debian_gvproxy(state_dir, allow_download=False)
        if force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        if network_mode == 'protected':
            bundle = dreg.read_vpn_bundle(state_dir, vm_id)
            if bundle is None:
                raise RuntimeError('Protected mode requires validated atomic vpn-bundle.json')
            endpoints = [tuple(ep) for ep in bundle['endpoints']]
            mihomo_cfg = bundle['mihomo_config']
            policy = debian_policy.DebianPacketPolicy(
                mac,
                endpoints,
                vnc_port=GUEST_VNC_PORT,
                offline=False,
                guest_ip=GUEST_IP,
                gateway_ip=GATEWAY_IP,
                gateway_mac=GATEWAY_MAC,
            )
            mihomo_bin = artifacts.ensure_mihomo_linux(state_dir, allow_download=False)
        elif network_mode == 'offline':
            mihomo_cfg = None
            mihomo_bin = None
            policy = _offline_policy(mac)
        else:
            raise RuntimeError('Unsupported network mode: ' + network_mode)

        if force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        configured_shares = dreg.read_debian_shares(state_dir, vm_id)
        enabled_shares = [s for s in configured_shares if s.get('enabled', True)]

        run_dir = Path(tempfile.mkdtemp(prefix=f'run-{vm_id[:8]}-', dir=str(work_base))).resolve(strict=True)
        os.chmod(run_dir, 0o700)
        run_dir_lock_fd = os.open(str(run_dir / '.run.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        fcntl.flock(run_dir_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        status['active_shares'] = enabled_shares
        status['packet_stats'] = policy.snapshot()
        _write_status(vdir, status)

        share_args: list[str] = []
        guest_mounts: list[tuple[str, str, bool]] = []

        # Dedicated private 0700 read-only share for VNC password (never in 0755 script!).
        vnc_stage = run_dir / 'vnc-stage'
        vnc_stage.mkdir(mode=0o700)
        vnc_pass_file = vnc_stage / 'vnc-pass'
        vnc_pass_file.write_text(vnc_password + '\n', encoding='utf-8')
        os.chmod(vnc_pass_file, 0o600)
        share_args.extend(['--share', f'gvm-vnc:{vnc_stage}:ro'])

        if network_mode == 'protected':
            assert mihomo_bin is not None and mihomo_cfg is not None
            vpn_stage = run_dir / 'vpn-stage'
            vpn_stage.mkdir(mode=0o700)
            shutil.copyfile(mihomo_bin, vpn_stage / 'mihomo')
            os.chmod(vpn_stage / 'mihomo', 0o755)
            vpn_config_file = vpn_stage / 'config.yaml'
            vpn_config_file.write_text(
                json.dumps(mihomo_cfg, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n',
                encoding='utf-8',
            )
            os.chmod(vpn_config_file, 0o600)
            share_args.extend(['--share', f'gvm-vpn:{vpn_stage}:ro'])

        for idx, sh in enumerate(enabled_shares):
            tag = f'gvm-s{idx}'
            mode = 'ro' if sh['read_only'] else 'rw'
            share_args.extend(['--share', f'{tag}:{sh["path"]}:{mode}'])
            guest_mounts.append((tag, sh['name'], bool(sh['read_only'])))

        seed_iso = run_dir / 'seed.iso'
        host_tz = _detect_host_timezone() if network_mode == 'offline' else None
        host_epoch = int(time.time()) if network_mode == 'offline' else None
        boot_script = _build_guest_boot_script(
            network_mode=network_mode,
            share_mounts=guest_mounts,
            host_timezone=host_tz,
            host_utc_epoch=host_epoch,
        )
        build_seed_iso(
            seed_iso,
            work_root=run_dir,
            instance_id=f'gold-deb-{vm_id[:8]}-{int(time.time())}',
            hostname=f'gold-{vm_id[:8]}',
            boot_script=boot_script,
            timezone=host_tz,
        )
        if force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        # Use short /private/tmp dir for AF_UNIX sockets so sun_path stays << 104 bytes on Darwin!
        sock_dir = artifacts.short_socket_dir('gl-')
        gv_sock = sock_dir / 'gv.sock'
        client_sock = sock_dir / 'f.sock'
        gv_cfg = run_dir / 'gv.yaml'
        gv_cfg.write_text(
            'stack:\n'
            '  subnet: "192.168.127.0/24"\n'
            f'  gatewayIP: "{GATEWAY_IP}"\n'
            f'  deviceIP: "{GUEST_IP}"\n'
            f'  hostIP: "{HOST_IP}"\n'
            f'  gatewayMacAddress: "{GATEWAY_MAC}"\n'
            '  dhcpStaticLeases:\n'
            f'    "{GUEST_IP}": "{mac}"\n'
            '  forwards:\n'
            f'    "127.0.0.1:{vnc_port}": "{GUEST_IP}:{GUEST_VNC_PORT}"\n',
            encoding='utf-8',
        )
        status['gvproxy_config'] = str(gv_cfg)

        backend_log = (run_dir / 'gvproxy.log').open('wb')
        backend = subprocess.Popen(
            [str(gvproxy_bin), '--config', str(gv_cfg), '--listen-vfkit', f'unixgram://{gv_sock}',
             '--mtu', '1500'],
            stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
        )

        deadline = time.monotonic() + 15.0
        while not gv_sock.exists():
            if force_stop or graceful_requested:
                status['state'] = 'stopped'
                return 0
            if backend.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('gvproxy backend failed to start')
            time.sleep(0.05)

        backend_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        backend_sock.bind(str(client_sock))
        backend_sock.connect(str(gv_sock))
        host_sock, vm_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        for sock in (backend_sock, host_sock, vm_sock):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        backend_sock.send(b'VFKT')
        backend_sock.setblocking(False)
        host_sock.setblocking(False)

        vm_fd = vm_sock.fileno()
        os.set_inheritable(vm_fd, True)
        # Inherit lock_fd into GoldDebianVM so the kernel holds run.lock as long as
        # the VZ helper lives, even if debian_launcher.py is killed abruptly (closes P0-3!).
        os.set_inheritable(lock_fd, True)

        ready_file = run_dir / 'vm.ready'
        serial_log = vdir / 'serial.log'
        cmd = [
            str(helper_bin),
            '--disk', str(vdir / 'disk.raw'),
            '--seed-iso', str(seed_iso),
            '--efi-vars', str(vdir / 'efi-vars.bin'),
            '--machine-id', str(vdir / 'machine-id.bin'),
            '--ready-file', str(ready_file),
            '--mac', mac,
            '--cpus', str(cpus),
            '--memory-mib', str(memory_mib),
            '--net-fd', str(vm_fd),
            '--serial-log', str(serial_log),
            *share_args,
        ]
        child = subprocess.Popen(cmd, pass_fds=(vm_fd, lock_fd), stdin=subprocess.DEVNULL, close_fds=True)
        vm_sock.close()
        vm_sock = None

        # Stay in 'starting' until GoldDebianVM writes vm.ready (confirming vm.start + SIGUSR2 handler ready!).
        status.update(state='starting', vm_pid=child.pid, gvproxy_pid=backend.pid)
        _write_status(vdir, status)

        sel.register(host_sock, selectors.EVENT_READ, 'from_vm')
        sel.register(backend_sock, selectors.EVENT_READ, 'from_gv')

        vnc_banner: list[str] = []

        def _probe_loop() -> None:
            while not probe_stop.is_set() and not vnc_verified.is_set():
                if not vnc_banner:
                    banner = _probe_rfb(vnc_port, timeout=0.8)
                    if banner:
                        vnc_banner.append(banner)
                probe_stop.wait(0.8)

        threading.Thread(target=_probe_loop, daemon=True).start()

        last_status_flush = time.monotonic()
        t_start = last_status_flush
        last_port_check = t_start
        last_serial_check = t_start
        serial_offset = 0
        vm_ready = False
        backend_dead = False
        backend_error: str | None = None
        acpi = _AcpiShutdownTracker()

        def _handle_backend_failure(reason: str) -> None:
            nonlocal backend_dead, backend_error, graceful_requested
            if backend_dead:
                return
            backend_dead = True
            try:
                sel.unregister(backend_sock)
            except (KeyError, ValueError):
                pass
            if not user_requested_stop and backend_error is None:
                backend_error = reason
            graceful_requested = True
            print(f'[debian_launcher] gvproxy failure ({reason}); requesting graceful ACPI shutdown', file=sys.stderr, flush=True)

        while child.poll() is None and not force_stop:
            now = time.monotonic()

            # Monitor gvproxy backend health every iteration.
            if not backend_dead and backend.poll() is not None:
                _handle_backend_failure(f'gvproxy_exit_{backend.returncode}')

            # M-3: NEVER delete staged secrets at vm.ready (guest may not have mounted/read them yet).
            if not vm_ready and ready_file.is_file():
                vm_ready = True
                if status['state'] == 'starting':
                    status['state'] = 'running'
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now

            # NEW-M-2: Send ACPI SIGUSR2 once vm_ready, then resend every 20s up to 5 times while stopping.
            if acpi.step(
                graceful_requested=graceful_requested,
                vm_ready=vm_ready,
                child_alive=(child.poll() is None),
                now=now,
            ):
                try:
                    child.send_signal(signal.SIGUSR2)
                except ProcessLookupError:
                    pass
                if status['state'] != 'stopping':
                    status['state'] = 'stopping'
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now

            # M-13 + NEW-L-4 + M-3: Verify VNC listener belongs to our gvproxy before setting vnc_ready=True,
            # and immediately scrub staged secret files once vnc_ready first becomes True.
            if not status['vnc_ready'] and vnc_banner:
                owner = _check_gvproxy_vnc_listener(backend.pid, vnc_port)
                if owner == 'owned':
                    status['vnc_ready'] = True
                    vnc_verified.set()
                    _cleanup_stage_secrets((vnc_pass_file, vpn_config_file))
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now
                    if self_test and not acpi.sent_initial:
                        graceful_requested = True
                        user_requested_stop = True
                elif owner == 'in_use_by_other':
                    raise LauncherError(
                        'vnc_port_in_use',
                        f'本地 VNC 端口 127.0.0.1:{vnc_port} 已被其他进程占用',
                    )
                else:
                    vnc_banner.clear()
            elif not status['vnc_ready'] and not backend_dead and (now - last_port_check >= 2.0):
                last_port_check = now
                if _check_gvproxy_vnc_listener(backend.pid, vnc_port) == 'in_use_by_other':
                    raise LauncherError(
                        'vnc_port_in_use',
                        f'本地 VNC 端口 127.0.0.1:{vnc_port} 已被其他进程占用',
                    )

            # L-11: Detect Mihomo startup failure emitted to /dev/hvc0 -> serial.log.
            if (
                network_mode == 'protected'
                and not status.get('mihomo_failed')
                and (now - last_serial_check >= 2.0)
            ):
                last_serial_check = now
                serial_offset, mihomo_err = _scan_serial_for_mihomo_failure(serial_log, serial_offset)
                if mihomo_err is not None:
                    status['mihomo_failed'] = True
                    status['mihomo_error'] = mihomo_err
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now

            if self_test and not status['vnc_ready'] and now - t_start > 45.0:
                raise RuntimeError('Self-test timeout waiting for VNC RFB banner')
            if self_test and acpi.sent_initial and now - t_start > 75.0:
                raise RuntimeError('Self-test timeout waiting for graceful ACPI poweroff')

            # Opt 2: Throttle packet_stats persistence (every 10s, only when changed).
            if now - last_status_flush >= STATUS_FLUSH_INTERVAL_SECONDS:
                snap = policy.snapshot()
                if snap != status.get('packet_stats'):
                    status['packet_stats'] = snap
                    _write_status(vdir, status)
                last_status_flush = now

            # Opt 1: Batch-drain ready frames with per-turn cap to prevent starvation.
            for key, _ in sel.select(timeout=0.05):
                sock = key.fileobj
                for _ in range(MAX_FRAMES_PER_POLL):
                    try:
                        data, _, flags, _ = sock.recvmsg(4096)
                    except BlockingIOError:
                        break
                    if not data or (flags & socket.MSG_TRUNC):
                        continue
                    if key.data == 'from_vm':
                        if backend_dead:
                            continue
                        if policy.allow_outbound(data):
                            try:
                                backend_sock.send(data)
                            except OSError as exc:
                                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                    # L-8: Trigger graceful ACPI shutdown instead of hard-killing guest.
                                    _handle_backend_failure(f'gvproxy_send_{exc.errno}')
                                    break
                    else:
                        if policy.allow_inbound(data):
                            try:
                                host_sock.send(data)
                            except OSError as exc:
                                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                    graceful_requested = True
                                    break

        if force_stop and child.poll() is None:
            _stop_proc(child, signum=signal.SIGTERM, timeout=10.0)

        rc = child.poll()
        status['exit_code'] = rc
        if backend_error and not force_stop:
            status['state'] = 'failed-closed'
            status['error_type'] = backend_error
            return 1
        if not force_stop and rc not in (0, None):
            status['state'] = 'failed'
            status['error_type'] = f'vm_exit_{rc}'
            return 1
        status['state'] = 'stopped'
        return 0
    except Exception as exc:
        status['state'] = 'failed-closed'
        status['error_type'] = getattr(exc, 'error_type', type(exc).__name__)
        print(f'[debian_launcher] Failed closed ({status["error_type"]}): {exc}', file=sys.stderr, flush=True)
        return 1
    finally:
        probe_stop.set()
        sel.close()
        if child is not None and child.poll() is None:
            _stop_proc(child, signum=signal.SIGTERM, timeout=10.0)
        for sock in (host_sock, vm_sock, backend_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        _stop_proc(backend, signum=signal.SIGTERM, timeout=5.0)
        if backend_log is not None:
            backend_log.close()
        _cleanup_stage_secrets((vnc_pass_file, vpn_config_file))
        if run_dir_lock_fd is not None:
            try:
                os.close(run_dir_lock_fd)
            except OSError:
                pass
        if run_dir is not None:
            shutil.rmtree(run_dir, ignore_errors=True)
        if sock_dir is not None:
            shutil.rmtree(sock_dir, ignore_errors=True)
        status['ended_unix'] = time.time()
        if policy is not None:
            status['packet_stats'] = policy.snapshot()
        try:
            _write_status(vdir, status)
        finally:
            os.close(lock_fd)
            if installed_signals:
                signal.signal(signal.SIGTERM, prev_sigterm)
                signal.signal(signal.SIGINT, prev_sigint)
                signal.signal(signal.SIGUSR2, prev_sigusr2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description='Protected launcher for Gold Debian 13 ARM64 VMs')
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--vm-id', required=True)
    ap.add_argument('--network-mode', choices=('protected', 'offline'), default='protected')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args(argv)
    return run_vm(
        state_dir=args.state_dir,
        source_dir=args.source_dir,
        vm_id=args.vm_id,
        network_mode=args.network_mode,
        self_test=args.self_test,
    )


if __name__ == '__main__':
    raise SystemExit(main())
