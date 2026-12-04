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
import selectors
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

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
  sleep 1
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
        vpn_block = """
# Offline sandbox mode: no external egress and no host proxy forwarding.
pkill -x mihomo 2>/dev/null || true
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
  Xtigervnc :1 -SecurityTypes VncAuth -PasswordFile "$HOME/.vnc/passwd" -localhost no -geometry 1440x900 -dpi 96 >/tmp/vnc.log 2>&1 &
  sleep 1.2
  eval "$(dbus-launch --sh-syntax)"
  xdg-mime default gold-browser.desktop x-scheme-handler/http x-scheme-handler/https 2>/dev/null || true
  xsetroot -solid "#1c1c1e" 2>/dev/null || true
  openbox >/tmp/openbox.log 2>&1 &
  sleep 0.8
  tint2 >/tmp/tint2.log 2>&1 &
  while [ -e /run/gold-ime-preparing ]; do sleep 1; done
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
) -> None:
    tmp = Path(tempfile.mkdtemp(prefix='seed-', dir=str(work_root)))
    os.chmod(tmp, 0o700)
    try:
        (tmp / 'meta-data').write_text(
            f'instance-id: {instance_id}\nlocal-hostname: {hostname}\n',
            encoding='utf-8',
        )
        b64 = base64.b64encode(boot_script.encode('utf-8')).decode('ascii')
        user_data = (
            '#cloud-config\n'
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

    # Acquire exclusive run lock IMMEDIATELY before any compile/validation work.
    lock_path = vdir / 'run.lock'
    if lock_path.is_symlink():
        raise RuntimeError('Refusing symlinked run.lock')
    lock_fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        print('Debian VM is already running', file=sys.stderr, flush=True)
        return 3

    status: dict = {
        'version': 1,
        'vm_id': vm_id,
        'state': 'starting',
        'network_mode': network_mode,
        'network_protected': True,
        'launcher_pid': os.getpid(),
        'vm_pid': None,
        'gvproxy_pid': None,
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
    sock_dir: Path | None = None
    sel = selectors.DefaultSelector()
    probe_stop = threading.Event()
    force_stop = False
    graceful_requested = False

    try:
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
        gvproxy_bin = artifacts.ensure_debian_gvproxy(state_dir, allow_download=False)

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

        configured_shares = dreg.read_debian_shares(state_dir, vm_id)
        enabled_shares = [s for s in configured_shares if s.get('enabled', True)]

        work_base = artifacts.tmp_root(state_dir)
        run_dir = Path(tempfile.mkdtemp(prefix=f'run-{vm_id[:8]}-', dir=str(work_base))).resolve(strict=True)
        os.chmod(run_dir, 0o700)

        status['active_shares'] = enabled_shares
        status['packet_stats'] = policy.snapshot()
        _write_status(vdir, status)

        def _on_signal(signum: int, _frame: object) -> None:
            nonlocal force_stop, graceful_requested
            if signum == signal.SIGUSR2:
                graceful_requested = True
            else:
                force_stop = True

        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGUSR2, _on_signal)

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
            (vpn_stage / 'config.yaml').write_text(
                json.dumps(mihomo_cfg, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n',
                encoding='utf-8',
            )
            os.chmod(vpn_stage / 'config.yaml', 0o600)
            share_args.extend(['--share', f'gvm-vpn:{vpn_stage}:ro'])

        for idx, sh in enumerate(enabled_shares):
            tag = f'gvm-s{idx}'
            mode = 'ro' if sh['read_only'] else 'rw'
            share_args.extend(['--share', f'{tag}:{sh["path"]}:{mode}'])
            guest_mounts.append((tag, sh['name'], bool(sh['read_only'])))

        seed_iso = run_dir / 'seed.iso'
        boot_script = _build_guest_boot_script(
            network_mode=network_mode,
            share_mounts=guest_mounts,
        )
        build_seed_iso(
            seed_iso,
            work_root=run_dir,
            instance_id=f'gold-deb-{vm_id[:8]}-{int(time.time())}',
            hostname=f'gold-{vm_id[:8]}',
            boot_script=boot_script,
        )

        # Use short /private/tmp dir for AF_UNIX sockets so sun_path stays << 104 bytes on Darwin!
        sock_dir = artifacts.short_socket_dir('gl-')
        gv_sock = sock_dir / 'gv.sock'
        api_sock = sock_dir / 'api.sock'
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

        backend_log = (run_dir / 'gvproxy.log').open('wb')
        backend = subprocess.Popen(
            [str(gvproxy_bin), '--config', str(gv_cfg), '--listen-vfkit', f'unixgram://{gv_sock}',
             '--services', f'unix://{api_sock}', '--mtu', '1500'],
            stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
        )

        deadline = time.monotonic() + 15.0
        while not gv_sock.exists():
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
            while not probe_stop.is_set() and not vnc_banner:
                banner = _probe_rfb(vnc_port, timeout=0.8)
                if banner:
                    vnc_banner.append(banner)
                    return
                probe_stop.wait(0.8)

        threading.Thread(target=_probe_loop, daemon=True).start()

        last_status_flush = time.monotonic()
        t_start = last_status_flush
        vm_ready = False
        sent_acpi = False

        while child.poll() is None and not force_stop:
            now = time.monotonic()

            if not vm_ready and ready_file.is_file():
                vm_ready = True
                if status['state'] == 'starting':
                    status['state'] = 'running'
                    _write_status(vdir, status)
                    last_status_flush = now

            # On graceful SIGUSR2: wait until vm_ready (SIGUSR2 handler armed), then send ACPI request once!
            if graceful_requested and vm_ready and not sent_acpi:
                sent_acpi = True
                try:
                    child.send_signal(signal.SIGUSR2)
                except ProcessLookupError:
                    pass
                status['state'] = 'stopping'
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now

            if not status['vnc_ready'] and vnc_banner:
                status['vnc_ready'] = True
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now
                if self_test and not sent_acpi:
                    graceful_requested = True

            if self_test and not status['vnc_ready'] and now - t_start > 45.0:
                raise RuntimeError('Self-test timeout waiting for VNC RFB banner')
            if self_test and sent_acpi and now - t_start > 75.0:
                raise RuntimeError('Self-test timeout waiting for graceful ACPI poweroff')

            if now - last_status_flush >= 3.0:
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now

            for key, _ in sel.select(timeout=0.05):
                sock = key.fileobj
                try:
                    data, _, flags, _ = sock.recvmsg(4096)
                except BlockingIOError:
                    continue
                if not data or (flags & socket.MSG_TRUNC):
                    continue
                if key.data == 'from_vm':
                    if policy.allow_outbound(data):
                        try:
                            backend_sock.send(data)
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                raise
                else:
                    if policy.allow_inbound(data):
                        try:
                            host_sock.send(data)
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                raise

        if force_stop and child.poll() is None:
            _stop_proc(child, signum=signal.SIGTERM, timeout=10.0)

        rc = child.poll()
        status['exit_code'] = rc
        if not force_stop and rc not in (0, None):
            status['state'] = 'failed'
            status['error_type'] = f'vm_exit_{rc}'
            return 1
        status['state'] = 'stopped'
        return 0
    except Exception as exc:
        status['state'] = 'failed-closed'
        status['error_type'] = type(exc).__name__
        print(f'[debian_launcher] Failed closed ({type(exc).__name__}): {exc}', file=sys.stderr, flush=True)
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
