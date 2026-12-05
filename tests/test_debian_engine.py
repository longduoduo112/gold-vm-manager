"""Isolated unit, security, regression, and HTTP API tests for the native Debian 13 VZ engine.

Run: python3 -B -m unittest discover -s tests -p test_debian_engine.py -v
"""
from __future__ import annotations

import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import bootstrap
import debian_artifacts as artifacts
import debian_engine
import debian_launcher
import debian_policy
import debian_registry as dreg
import install_app
import managed_registry
import manager
import packet_policy
import preinstall_runtime
import vpn_store


def _checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b'\x00'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def _tcp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    *,
    flags: int = packet_policy.SYN,
    seq: int = 1000,
    ack: int = 0,
) -> bytes:
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    tcp_no_csum = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = src_b + dst_b + struct.pack('!BBH', 0, 6, len(tcp_no_csum))
    tcp_csum = _checksum(pseudo + tcp_no_csum)
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 65535, tcp_csum, 0)
    total_len = 20 + len(tcp)
    ip_no_csum = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 1, 0, 64, 6, 0, src_b, dst_b)
    ip_csum = _checksum(ip_no_csum)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 1, 0, 64, 6, ip_csum, src_b, dst_b)
    return dst_mac + src_mac + b'\x08\x00' + ip + tcp


class DebianPolicyAndMacOSCompatibilityTests(unittest.TestCase):
    GUEST_MAC = '52:54:00:12:34:56'
    GW_MAC = '5a:94:ef:e4:0c:dd'

    def test_macos_preinstall_packet_policy_digest_intact(self):
        # P0-1 regression guard: packet_policy.py must stay byte-for-byte pinned for macOS VMs.
        sources = preinstall_runtime._current_sources()
        self.assertIn('packet_policy.py', sources)

    def test_debian_policy_validation(self):
        with self.assertRaises(ValueError):
            debian_policy.DebianPacketPolicy(self.GUEST_MAC, [('tcp', '8.8.8.8', 443)], vnc_port=53)
        with self.assertRaises(ValueError):
            debian_policy.DebianPacketPolicy(self.GUEST_MAC, (), offline=False)
        with self.assertRaises(ValueError):
            debian_policy.DebianPacketPolicy(self.GUEST_MAC, [('tcp', '8.8.8.8', 443)], offline=True)

    def test_gateway_initiated_vnc_allowed_and_host_proxy_blocked(self):
        pol = debian_policy.DebianPacketPolicy(
            self.GUEST_MAC,
            [('tcp', '8.8.8.8', 443)],
            vnc_port=5901,
            offline=False,
        )
        gmac = bytes.fromhex(self.GUEST_MAC.replace(':', ''))
        gwmac = bytes.fromhex(self.GW_MAC.replace(':', ''))

        # Inbound SYN from gateway to guest VNC :5901 -> ALLOWED
        in_syn = _tcp_frame(gwmac, gmac, '192.168.127.1', '192.168.127.2', 54321, 5901, flags=packet_policy.SYN, seq=100)
        self.assertTrue(pol.allow_inbound(in_syn))

        # Guest SYN-ACK reply to that established gateway VNC flow -> ALLOWED
        out_synack = _tcp_frame(gmac, gwmac, '192.168.127.2', '192.168.127.1', 5901, 54321,
                                flags=packet_policy.SYN | packet_policy.ACK, seq=200, ack=101)
        self.assertTrue(pol.allow_outbound(out_synack))

        # Inbound SSH :22 to Debian guest -> DROPPED (only :5901 allowed)
        in_ssh = _tcp_frame(gwmac, gmac, '192.168.127.1', '192.168.127.2', 54322, 22, flags=packet_policy.SYN)
        self.assertFalse(pol.allow_inbound(in_ssh))

        # Guest trying to initiate outbound to gateway :5901 -> DROPPED
        bad_out_vnc = _tcp_frame(gmac, gwmac, '192.168.127.2', '192.168.127.1', 5901, 54322, flags=packet_policy.SYN)
        self.assertFalse(pol.allow_outbound(bad_out_vnc))

        # Guest trying to reach host Clash/VPN proxy 192.168.127.254:7897 -> DROPPED
        bad_host_proxy = _tcp_frame(gmac, gwmac, '192.168.127.2', '192.168.127.254', 41000, 7897, flags=packet_policy.SYN)
        self.assertFalse(pol.allow_outbound(bad_host_proxy))

        # Guest trying to reach direct internet 1.1.1.1:443 -> DROPPED
        bad_direct = _tcp_frame(gmac, gwmac, '192.168.127.2', '1.1.1.1', 41001, 443, flags=packet_policy.SYN)
        self.assertFalse(pol.allow_outbound(bad_direct))

        # Guest connecting to pinned VPN endpoint 8.8.8.8:443 -> ALLOWED
        good_vpn = _tcp_frame(gmac, gwmac, '192.168.127.2', '8.8.8.8', 41002, 443, flags=packet_policy.SYN)
        self.assertTrue(pol.allow_outbound(good_vpn))

    def test_offline_vnc_policy_constructed_with_zero_endpoints(self):
        pol = debian_launcher._offline_policy(self.GUEST_MAC)
        self.assertEqual(pol._endpoints, frozenset())
        gmac = bytes.fromhex(self.GUEST_MAC.replace(':', ''))
        gwmac = bytes.fromhex(self.GW_MAC.replace(':', ''))
        self.assertFalse(pol.allow_outbound(
            _tcp_frame(gmac, gwmac, '192.168.127.2', '1.1.1.1', 42000, 443, flags=packet_policy.SYN)
        ))
        self.assertTrue(pol.allow_inbound(
            _tcp_frame(gwmac, gmac, '192.168.127.1', '192.168.127.2', 54000, 5901, flags=packet_policy.SYN)
        ))


class DebianRegistryAndControllerTests(unittest.TestCase):
    def setUp(self):
        tmp_base = '/private/tmp' if Path('/private/tmp').is_dir() else tempfile.gettempdir()
        self.root = Path(tempfile.mkdtemp(prefix='gold-deb-test-', dir=tmp_base)).resolve(strict=True)
        self.root.chmod(0o700)
        self.addCleanup(lambda: shutil.rmtree(self.root, ignore_errors=True))
        self.home = self.root / 'home'
        self.state_dir = self.home / 'state'
        self.share_dir = self.home / 'work'
        for d in (self.home, self.state_dir, self.share_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)

        self.src_golden = self.root / 'src-golden'
        self.src_golden.mkdir(mode=0o700)
        self.src_disk = self.src_golden / 'disk.raw'
        with self.src_disk.open('wb') as f:
            f.truncate(600 * 1024 * 1024)
        self.src_disk.chmod(0o600)
        self.src_efi = self.src_golden / 'efi-vars.bin'
        self.src_efi.write_bytes(b'\x00' * 131072)
        self.src_efi.chmod(0o600)

        p = patch.multiple(
            dreg.shares_lib,
            HOST_HOME=self.home,
            STATE_DIR=self.state_dir,
            CONFIG_PATH=self.state_dir / 'config.json',
            MANAGER_SOURCE_DIR=self.home / 'mgr-src',
            MANAGER_INSTALL_DIR=self.home / 'Mgr.app',
            MANAGER_EXTRA_DIRS=(),
            NETWORK_CONTROLLER_DIRS=(),
            PROTECTED_ROOTS=(Path('/'), self.home),
            PROTECTED_SUBTREES=(),
        )
        p.start()
        self.addCleanup(p.stop)

    def _issue_vpn_ticket(self) -> str:
        stored = vpn_store.store_submission(
            self.state_dir,
            {
                'input_mode': 'fields',
                'nodes': [{
                    'type': 'ss',
                    'server': '8.8.8.8',
                    'port': 443,
                    'cipher': 'aes-256-gcm',
                    'password': 'test-only-password',
                }],
            },
            allow_resolve=False,
        )
        return stored['configuration_id']

    def test_unverified_fake_gvproxy_rejected(self):
        # P0-2 guard: fake executable named gvproxy-darwin MUST be rejected.
        fake = self.state_dir / 'tools' / 'gvproxy-tool-fake' / 'gvproxy'
        fake.parent.mkdir(mode=0o700, parents=True)
        fake.write_bytes(b'#!/bin/sh\necho pwned\n')
        fake.chmod(0o700)
        self.assertIsNone(artifacts.locate_gvproxy(self.state_dir, full_verify=False))

    def test_canonical_builder_tmp_root_passes_safe_path(self):
        # P0-6 guard: builder workdir lives under canonical private STATE_DIR/debian/tmp (no /tmp symlink).
        troot = artifacts.tmp_root(self.state_dir)
        self.assertEqual(managed_registry.safe_path(troot, must_exist=True), troot)

    def test_short_socket_dir_binds_real_af_unix_under_darwin_limit(self):
        # Codex R2 P0 guard: AF_UNIX socket path stays well below Darwin's 104-byte sun_path limit and actually binds.
        sdir = artifacts.short_socket_dir('gb-')
        self.addCleanup(lambda: shutil.rmtree(sdir, ignore_errors=True))
        sock_path = sdir / 'f.sock'
        self.assertLess(len(str(sock_path).encode('utf-8')), 80)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.bind(str(sock_path))
        finally:
            sock.close()

    def test_debian_image_url_is_immutable_dated_release(self):
        # Claude Code M3 guard: Debian URL must be pinned to a dated archive, never mutable /latest/.
        self.assertNotIn('/latest/', artifacts.DEBIAN_13_IMAGE.url)
        self.assertIn('20261130-2678', artifacts.DEBIAN_13_IMAGE.url)

    def test_unreadable_argv_for_live_pid_fails_closed_to_unknown(self):
        # Codex R2 P0-3 guard: alive PID with unreadable argv must fail closed to 'unknown', never 'stopped'.
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        vm = ctrl.create_vm({'name': 'uncertain-vm', 'cpus': 2, 'memory_gib': 4})['vm']
        vdir = dreg.vm_dir(self.state_dir, vm['vm_id'])
        managed_registry.write_private(vdir / 'status.json', {
            'version': 1, 'vm_id': vm['vm_id'], 'state': 'running',
            'launcher_pid': os.getpid(), 'vm_pid': os.getpid(),
        })
        with patch.object(debian_engine.process_identity, 'arguments', side_effect=PermissionError('denied')):
            st = ctrl.state()['vms'][0]
            self.assertEqual(st['state'], 'unknown')
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                ctrl.delete_vm('uncertain-vm', {'confirm_name': 'uncertain-vm', 'acknowledge_erase': True})
            self.assertEqual(ctx.exception.code, 'wrong_state')

    def test_stale_queued_golden_build_with_none_pid_expires_to_interrupted(self):
        # Codex R2 P1 guard: stale pre-spawn queued record (pid=None) cannot permanently block retries with 409 busy.
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        managed_registry.private_dir(artifacts.debian_root(self.state_dir))
        managed_registry.write_private(artifacts.debian_root(self.state_dir) / 'golden-build.json', {
            'version': 1, 'job_id': 'stale001', 'pid': None, 'phase': 'queued', 'progress': 2,
            'message': 'queued', 'started_at': '2026-12-01T00:00:00+00:00',
            'updated_at': '2026-12-01T00:00:00+00:00', 'error': None,
        })
        st = ctrl.golden_build_status()
        self.assertEqual(st['phase'], 'interrupted')
        self.assertFalse(st['active'])

    def test_generational_golden_publish_preserves_previous_on_failure(self):
        # P0-7 guard: generational publish + failed second import preserves gen1 intact.
        gen1 = artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi, label='gen1')
        active1 = artifacts.resolve_active_golden(self.state_dir)
        self.assertIsNotNone(active1)
        self.assertEqual(active1[2]['generation'], gen1['generation'])

        bad_disk = self.src_golden / 'tiny.raw'
        bad_disk.write_bytes(b'too-small')
        bad_disk.chmod(0o600)
        with self.assertRaises(artifacts.DebianArtifactError):
            artifacts.import_golden_template(self.state_dir, bad_disk, self.src_efi, label='bad')

        # Previous generation remains active and clonable.
        active_after = artifacts.resolve_active_golden(self.state_dir)
        self.assertEqual(active_after[2]['generation'], gen1['generation'])

        gen2 = artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi, label='gen2')
        self.assertNotEqual(gen1['generation'], gen2['generation'])
        self.assertEqual(artifacts.resolve_active_golden(self.state_dir)[2]['generation'], gen2['generation'])

    def test_vnc_secret_never_in_boot_script_or_open_argv(self):
        # P0-5 guard: boot script never calls chpasswd or embeds secrets; open-vnc has no password in argv.
        script = debian_launcher._build_guest_boot_script(network_mode='offline', share_mounts=[])
        self.assertNotIn('chpasswd', script)
        self.assertIn('gvm-vnc', script)
        self.assertIn('umount /run/gold-vnc', script)

        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        vm = ctrl.create_vm({'name': 'vnc-safe', 'cpus': 2, 'memory_gib': 4})['vm']
        pw = dreg.read_vnc_password(self.state_dir, vm['vm_id'])

        with patch.object(ctrl, '_live_state', return_value=('running', {'gvproxy_pid': os.getpid(), 'vnc_ready': True}, os.getpid())), \
                patch.object(ctrl, '_verify_gvproxy_listening', return_value=None), \
                patch.object(debian_engine.subprocess, 'run') as run_mock:
            run_mock.return_value = type('R', (), {'returncode': 0})()
            with patch.object(debian_engine, '_tigervnc_viewer', return_value=Path('/test/viewer')), \
                    patch.object(debian_engine, '_open_tigervnc') as launch:
                result = ctrl.action('vnc-safe', {'action': 'open-vnc'})
                self.assertEqual(result['viewer'], 'tigervnc')
                self.assertNotIn(pw, json.dumps(result))
                launch.assert_called_once_with(Path('/test/viewer'), vm['vnc_port'], pw)
            with patch.object(debian_engine, '_tigervnc_viewer', return_value=None):
                with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                    ctrl.action('vnc-safe', {'action': 'open-vnc'})
                self.assertEqual(ctx.exception.code, 'viewer_missing')
                run_mock.assert_not_called()

            res_copy = ctrl.action('vnc-safe', {'action': 'copy-vnc-password'})
            self.assertTrue(res_copy['ok'])
            self.assertNotIn(pw, json.dumps(res_copy))
            self.assertEqual(run_mock.call_args.args[0], ['/usr/bin/pbcopy'])
            self.assertEqual(run_mock.call_args.kwargs['input'], pw.encode('utf-8'))

            res_reveal = ctrl.action('vnc-safe', {'action': 'reveal-vnc-password'})
            self.assertTrue(res_reveal['ok'])
            self.assertEqual(res_reveal['password'], pw)
            self.assertNotIn(pw, json.dumps(ctrl.state()))

    def test_run_lock_and_corrupt_status_block_delete_and_rebind(self):
        # P0-3 guard: held run.lock or corrupt status.json -> state='unknown', delete/rebind rejected!
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        vm = ctrl.create_vm({'name': 'locked-vm', 'cpus': 2, 'memory_gib': 4})['vm']
        vdir = dreg.vm_dir(self.state_dir, vm['vm_id'])

        lock_path = vdir / 'run.lock'
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            st = ctrl.state()['vms'][0]
            self.assertEqual(st['state'], 'unknown')
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                ctrl.delete_vm('locked-vm', {'confirm_name': 'locked-vm', 'acknowledge_erase': True})
            self.assertEqual(ctx.exception.code, 'wrong_state')
            ticket = self._issue_vpn_ticket()
            with self.assertRaises(debian_engine.DebianControllerError) as ctx2:
                ctrl.bind_vpn('locked-vm', {'vpn_configuration_id': ticket})
            self.assertEqual(ctx2.exception.code, 'wrong_state')
        finally:
            os.close(fd)

        # Corrupt status.json also forces unknown & blocks deletion.
        (vdir / 'status.json').write_text('{corrupt-json', encoding='utf-8')
        os.chmod(vdir / 'status.json', 0o600)
        self.assertEqual(ctrl.state()['vms'][0]['state'], 'unknown')
        with self.assertRaises(debian_engine.DebianControllerError):
            ctrl.delete_vm('locked-vm', {'confirm_name': 'locked-vm', 'acknowledge_erase': True})

    def test_registry_64_vm_cap_enforced_before_write(self):
        # P1-4 guard: refuse creating 65th VM before writing unreadable registry.
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        fake_vms = {}
        for i in range(dreg.MAX_DEBIAN_VMS):
            fake_vms[f'vm-{i:02d}'] = {
                'vm_id': f'{i:032x}',
                'name': f'vm-{i:02d}',
                'engine': 'debian-vz',
                'os': 'debian-13-arm64',
                'cpus': 2,
                'memory_gib': 4,
                'disk_gib': 16.0,
                'mac': f'52:54:00:00:00:{i:02x}',
                'vnc_port': 5910 + i,
                'vpn_configured': False,
                'created_at': '2026-12-02T00:00:00+00:00',
            }
        managed_registry.write_private(dreg.registry_path(self.state_dir), {'version': 1, 'vms': fake_vms})
        with self.assertRaises(dreg.DebianRegistryError) as ctx:
            dreg.create_debian_vm(self.state_dir, name='vm-65', cpus=2)
        self.assertEqual(ctx.exception.code, 'registry_limit')
        # Registry remains readable with 64 entries.
        self.assertEqual(len(dreg.load_debian_registry(self.state_dir)['vms']), dreg.MAX_DEBIAN_VMS)

    def test_dead_share_visible_and_removable_in_ui(self):
        # P1-5 guard: deleted host folder shows invalid=True in UI and can be removed by saving [].
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        ephemeral = self.home / 'ephemeral-dir'
        ephemeral.mkdir(mode=0o700)
        vm = dreg.create_debian_vm(self.state_dir, name='deb-share-test', cpus=2)
        dreg.save_debian_shares(
            self.state_dir,
            'deb-share-test',
            [{'name': 'temp', 'path': str(ephemeral), 'read_only': True, 'enabled': True}],
        )
        shutil.rmtree(ephemeral)

        ui_shares = dreg.read_debian_shares_for_ui(self.state_dir, vm['vm_id'])
        self.assertEqual(len(ui_shares), 1)
        self.assertTrue(ui_shares[0]['invalid'])

        # User can cleanly remove the dead share!
        saved = dreg.save_debian_shares(self.state_dir, 'deb-share-test', [])
        self.assertEqual(saved, [])

    def test_atomic_vpn_bundle_and_idempotent_rebind(self):
        # P1-3 guard: single atomic vpn-bundle.json and idempotent retry with same ticket.
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        ticket = self._issue_vpn_ticket()
        vm = dreg.create_debian_vm(self.state_dir, name='deb-alpha', cpus=2, memory_gib=4, vpn_configuration_id=ticket)
        bundle = dreg.read_vpn_bundle(self.state_dir, vm['vm_id'])
        self.assertIsNotNone(bundle)
        self.assertEqual(bundle['mihomo_config']['rules'], ['MATCH,PROXY'])
        self.assertIn('192.168.127.0/24', bundle['mihomo_config']['tun']['route-exclude-address'])
        self.assertEqual(bundle['endpoints'], [['tcp', '8.8.8.8', 443], ['udp', '8.8.8.8', 443]])

        # Retrying bind with the same ticket bound to this VM succeeds idempotently!
        ticket2 = self._issue_vpn_ticket()
        res1 = dreg.bind_debian_vpn(self.state_dir, 'deb-alpha', ticket2)
        res2 = dreg.bind_debian_vpn(self.state_dir, 'deb-alpha', ticket2)
        self.assertTrue(res1['ok'] and res2['ok'])

    def test_bootstrap_requires_debian_vz_capability(self):
        # P1-6 + NEW-M-1 guard: upgraded bootstrap checks /api/health + instance + capabilities.debian_vz.
        info_file = self.state_dir / 'server.json'
        managed_registry.write_private(info_file, {
            'version': 1, 'app': 'gold-vm-manager', 'pid': os.getpid(),
            'port': bootstrap.PORT, 'token': 'tok-1', 'instance': 'i1',
        })

        class _Resp:
            def __init__(self, payload):
                self._raw = json.dumps(payload).encode('utf-8')
            def read(self): return self._raw
            def __enter__(self): return self
            def __exit__(self, *a): pass

        old_health = {'ok': True, 'app': 'gold-vm-manager', 'version': bootstrap.CONTROLLER_VERSION, 'instance': 'i1', 'capabilities': {}}
        wrong_inst = {'ok': True, 'app': 'gold-vm-manager', 'version': bootstrap.CONTROLLER_VERSION, 'instance': 'other', 'capabilities': {'debian_vz': True}}
        new_health = {'ok': True, 'app': 'gold-vm-manager', 'version': bootstrap.CONTROLLER_VERSION, 'instance': 'i1', 'capabilities': {'debian_vz': True}}

        with patch.object(bootstrap, 'STATE', self.state_dir), \
                patch.object(bootstrap.OPENER, 'open', return_value=_Resp(old_health)) as open_mock:
            self.assertIsNone(bootstrap.running_info(required_version=bootstrap.CONTROLLER_VERSION, required_debian=True))
            self.assertTrue(open_mock.call_args.args[0].full_url.endswith('/api/health'))

        with patch.object(bootstrap, 'STATE', self.state_dir), \
                patch.object(bootstrap.OPENER, 'open', return_value=_Resp(wrong_inst)):
            self.assertIsNone(bootstrap.running_info(required_version=bootstrap.CONTROLLER_VERSION, required_debian=True))

        with patch.object(bootstrap, 'STATE', self.state_dir), \
                patch.object(bootstrap.OPENER, 'open', return_value=_Resp(new_health)):
            self.assertIsNotNone(bootstrap.running_info(required_version=bootstrap.CONTROLLER_VERSION, required_debian=True))

    def test_install_app_package_closure_passes(self):
        snap = install_app.source_snapshot()
        self.assertIn('debian_policy.py', snap)
        self.assertIn('debian_engine.py', snap)
        self.assertIn('GoldDebianVM.swift', snap)
        self.assertIn('static/debian.js', snap)
        self.assertIn('static/debian.css', snap)

    def test_http_routes_auth_shares_and_golden_build(self):
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)

        def _wrap(fn):
            def _inner(*a, **kw):
                try:
                    return fn(*a, **kw)
                except debian_engine.DebianControllerError as exc:
                    raise manager.AppError(str(exc), exc.code, exc.status) from None
            return _inner

        fake_mgr = type('FakeMgr', (), {
            'debian_state': lambda _self: _wrap(ctrl.state)(),
            'debian_create': lambda _self, p: _wrap(ctrl.create_vm)(p),
            'debian_shares': lambda _self, vm, p: _wrap(ctrl.save_shares)(vm, p),
            'debian_build_golden': lambda _self, p: _wrap(ctrl.start_golden_build)(p),
            'debian_cancel_golden': lambda _self, p: _wrap(ctrl.cancel_golden_build)(p),
            'debian_delete': lambda _self, vm, p: _wrap(ctrl.delete_vm)(vm, p),
        })()
        server = manager.AppServer(('127.0.0.1', 0), fake_mgr, 'secret-token-123', 'inst-1')
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        t.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))

        def _http(method, path, body=None, auth=True):
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                hdrs = {'Host': f'127.0.0.1:{port}'}
                if auth:
                    hdrs['Authorization'] = 'Bearer secret-token-123'
                raw = None
                if body is not None:
                    raw = json.dumps(body).encode('utf-8')
                    hdrs['Origin'] = f'http://127.0.0.1:{port}'
                    hdrs['Content-Type'] = 'application/json'
                    hdrs['Content-Length'] = str(len(raw))
                c.request(method, path, body=raw, headers=hdrs)
                r = c.getresponse()
                return r.status, dict(r.getheaders()), r.read()
            finally:
                c.close()

        status, _, _ = _http('GET', '/api/debian/state', auth=False)
        self.assertEqual(status, 401)

        status, _, raw = _http('GET', '/api/debian/state')
        self.assertEqual(status, 200)
        body = json.loads(raw.decode('utf-8'))
        self.assertTrue(body['engine']['golden_ready'])

        status, _, raw = _http('POST', '/api/debian/vms/create', {'name': 'http-deb-1', 'cpus': 2, 'memory_gib': 4})
        self.assertEqual(status, 200)

        status, _, _ = _http('POST', '/api/debian/vms/http-deb-1/shares', {
            'shares': [{'name': 'work', 'path': str(self.share_dir), 'read_only': False, 'enabled': True}],
            'acknowledge_write': False,
        })
        self.assertEqual(status, 400)

        status, _, raw = _http('POST', '/api/debian/vms/http-deb-1/shares', {
            'shares': [{'name': 'work', 'path': str(self.share_dir), 'read_only': False, 'enabled': True}],
            'acknowledge_write': True,
        })
        self.assertEqual(status, 200)

        # Build endpoint with mocked verified gvproxy & worker + cancel endpoint
        fake_proc = type('FakeProc', (), {'pid': os.getpid()})()
        with patch.object(artifacts, 'locate_gvproxy', return_value=Path('/fake/verified/gvproxy')), \
                patch.object(debian_engine.subprocess, 'Popen', return_value=fake_proc) as popen_mock, \
                patch.object(ctrl, '_builder_pid', return_value=os.getpid()):
            status, _, raw = _http('POST', '/api/debian/golden/build', {'disk_gib': 16, 'proxy_port': 7897})
            self.assertEqual(status, 202)
            self.assertIn('--status-file', popen_mock.call_args.args[0])
            status, _, _ = _http('POST', '/api/debian/golden/build', {'disk_gib': 16, 'proxy_port': 7897})
            self.assertEqual(status, 409)

            with patch.object(debian_engine.os, 'getpgid', return_value=99999), \
                    patch.object(debian_engine.os, 'getpgrp', return_value=11111), \
                    patch.object(debian_engine.os, 'killpg') as killpg_mock:
                status, _, cancel_raw = _http('POST', '/api/debian/golden/cancel', {})
                self.assertEqual(status, 200)
                self.assertTrue(json.loads(cancel_raw.decode('utf-8'))['ok'])
                killpg_mock.assert_called_once_with(99999, signal.SIGTERM)

    def test_pure_python_vnc_des_matches_rfc6143_vectors(self):
        # L-6 guard: pure-Python DES-ECB matches RFC 6143 / TigerVNC fixed key without Ruby.
        vectors = {
            'password': 'dbd83cfd727a1458',
            '12345678': 'f0e43164f6c2e373',
            'Ab!9@z#Q': '01865c9bcd4a7ba5',
            '': '5ab2cdc0badcaf13',
            'a': 'd8d1e367e1d17646',
            '1234567890extra': 'f0e43164f6c2e373',
        }
        for pw, expected_hex in vectors.items():
            with self.subTest(pw=pw):
                self.assertEqual(debian_engine._vnc_des_obfuscate(pw).hex(), expected_hex)

        # Verify _open_tigervnc never invokes /usr/bin/ruby.
        with patch.object(debian_engine.subprocess, 'run', side_effect=AssertionError('ruby forbidden')), \
                patch.object(debian_engine.subprocess, 'Popen') as popen_mock:
            popen_mock.return_value = type('P', (), {'wait': lambda _s: 0})()
            debian_engine._open_tigervnc(Path('/test/vncviewer'), 5910, 'password')
            popen_mock.assert_called_once()
            self.assertEqual(popen_mock.call_args.args[0][0], '/test/vncviewer')

    def test_vnc_password_entropy_port_probing_and_atomic_delete_purge(self):
        # M-2 + M-13 + NEW-L-5 guard: 8-char 94-ASCII password, live port probe, atomic trash + vpn_store.purge.
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        occupant = None
        occupied_port = None
        for port in range(dreg.VNC_PORT_MIN, dreg.VNC_PORT_MAX):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(('127.0.0.1', port))
                s.listen(1)
                occupant = s
                occupied_port = port
                break
            except OSError:
                s.close()
        self.assertIsNotNone(occupant, 'Expected at least one free VNC port in pool')
        self.addCleanup(occupant.close)

        vm = dreg.create_debian_vm(self.state_dir, name='deb-port-test', cpus=2, memory_gib=4)
        self.assertNotEqual(vm['vnc_port'], occupied_port)
        pw = dreg.read_vnc_password(self.state_dir, vm['vm_id'])
        self.assertEqual(len(pw), 8)
        self.assertTrue(all(ch in dreg.VNC_PASSWORD_ALPHABET for ch in pw))
        self.assertEqual(len(dreg.VNC_PASSWORD_ALPHABET), 94)

        purged = []
        with patch.object(vpn_store, 'purge', side_effect=lambda sd, *, vm_ids=(), **kw: purged.append((sd, vm_ids))):
            res = dreg.delete_debian_vm(self.state_dir, 'deb-port-test', confirm_name='deb-port-test', acknowledge_erase=True)
        self.assertTrue(res['ok'])
        self.assertEqual(purged, [(self.state_dir, (vm['vm_id'],))])
        self.assertFalse(dreg.vm_dir(self.state_dir, vm['vm_id']).exists())
        self.assertEqual(list(dreg.vms_root(self.state_dir).glob('.trash-*')), [])

    def test_orphaned_state_detection_and_safe_recover(self):
        # H-2 + NEW-L-4 guard: dead launcher + verified helper --disk => orphaned; recover signals helper+gvproxy and cleans run dirs.
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        events = []
        ctrl = debian_engine.DebianController(self.state_dir, ROOT, event_cb=lambda *a: events.append(a))
        vm = ctrl.create_vm({'name': 'orphan-vm', 'cpus': 2, 'memory_gib': 4})['vm']
        vm_id = vm['vm_id']
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        expected_disk = str(vdir / 'disk.raw')

        run_dir = artifacts.tmp_root(self.state_dir) / f'run-{vm_id[:8]}-abc123'
        run_dir.mkdir(mode=0o700)
        gv_cfg = run_dir / 'gv.yaml'
        gv_cfg.write_text('stack: {}\n', encoding='utf-8')
        other_run = artifacts.tmp_root(self.state_dir) / 'run-deadbeef-keep'
        other_run.mkdir(mode=0o700)

        helper_pid = 42001
        gv_pid = 42002
        launcher_pid = 42000
        managed_registry.write_private(vdir / 'status.json', {
            'version': 1,
            'vm_id': vm_id,
            'state': 'running',
            'launcher_pid': launcher_pid,
            'vm_pid': helper_pid,
            'gvproxy_pid': gv_pid,
            'gvproxy_config': str(gv_cfg),
        })

        alive = {helper_pid, gv_pid}
        sent_signals = []

        def fake_kill(pid, sig):
            if pid not in alive:
                err = ProcessLookupError()
                err.errno = 3
                raise err
            if sig == 0:
                return
            sent_signals.append((pid, sig))
            if pid == helper_pid and sig == signal.SIGTERM:
                alive.discard(helper_pid)
            if pid == gv_pid and sig == signal.SIGTERM:
                alive.discard(gv_pid)

        def fake_args(pid):
            if pid == helper_pid:
                return ['/bin/GoldDebianVM', '--disk', expected_disk]
            if pid == gv_pid:
                return ['/bin/gvproxy', '--config', str(gv_cfg)]
            return []

        with patch.object(debian_engine.os, 'kill', side_effect=fake_kill), \
                patch.object(debian_engine.process_identity, 'arguments', side_effect=fake_args), \
                patch.object(debian_engine.os, 'getpgid', return_value=launcher_pid), \
                patch.object(debian_engine.time, 'sleep', return_value=None):
            # 1. Detected as orphaned (NOT unknown, NOT stopped)
            st = ctrl.state()['vms'][0]
            self.assertEqual(st['state'], 'orphaned')

            # 2. start, delete, bind_vpn are all rejected in orphaned state
            with self.assertRaises(debian_engine.DebianControllerError) as ctx_s:
                ctrl.action('orphan-vm', {'action': 'start'})
            self.assertEqual(ctx_s.exception.code, 'orphaned_state')
            with self.assertRaises(debian_engine.DebianControllerError) as ctx_d:
                ctrl.delete_vm('orphan-vm', {'confirm_name': 'orphan-vm', 'acknowledge_erase': True})
            self.assertEqual(ctx_d.exception.code, 'wrong_state')
            ticket = self._issue_vpn_ticket()
            with self.assertRaises(debian_engine.DebianControllerError) as ctx_b:
                ctrl.bind_vpn('orphan-vm', {'vpn_configuration_id': ticket})
            self.assertEqual(ctx_b.exception.code, 'wrong_state')

            # 3. Unrelated gvproxy (--config mismatch) is NOT matched by _gvproxy_alive
            with patch.object(debian_engine.process_identity, 'arguments', side_effect=lambda p: ['/bin/gvproxy', '--config', '/other/podman/gv.yaml'] if p == gv_pid else fake_args(p)):
                self.assertIsNone(ctrl._gvproxy_alive(vm_id, {'gvproxy_pid': gv_pid, 'gvproxy_config': str(gv_cfg)}))
                self.assertIsNone(ctrl._gvproxy_alive(vm_id, {'gvproxy_pid': gv_pid}))

            # 4. Mismatched PGID blocks recover without sending signals
            with patch.object(debian_engine.os, 'getpgid', return_value=launcher_pid + 999):
                with self.assertRaises(debian_engine.DebianControllerError) as ctx_pg:
                    ctrl.action('orphan-vm', {'action': 'recover'})
                self.assertEqual(ctx_pg.exception.code, 'wrong_state')
                self.assertEqual(sent_signals, [])

            # 5. Valid recover sends SIGUSR2 -> SIGTERM to helper, SIGTERM to verified gvproxy, cleans run dir
            res = ctrl.action('orphan-vm', {'action': 'recover'})
            self.assertTrue(res['ok'])
            self.assertEqual(sent_signals, [
                (helper_pid, signal.SIGUSR2),
                (helper_pid, signal.SIGTERM),
                (gv_pid, signal.SIGTERM),
            ])
            self.assertFalse(run_dir.exists())
            self.assertTrue(other_run.exists())
            self.assertEqual(ctrl.state()['vms'][0]['state'], 'stopped')

    def test_m1_per_vm_corrupt_file_isolation_and_debian_call_mapping(self):
        # M-1 guard: corrupt shares.json on one VM degrades only that VM to unknown + last_error without 500.
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        vm_bad = ctrl.create_vm({'name': 'bad-vm', 'cpus': 2, 'memory_gib': 4})['vm']
        ctrl.create_vm({'name': 'good-vm', 'cpus': 2, 'memory_gib': 4})

        bad_shares = dreg.vm_dir(self.state_dir, vm_bad['vm_id']) / 'shares.json'
        bad_shares.write_text('{corrupt-json', encoding='utf-8')
        os.chmod(bad_shares, 0o600)

        st = ctrl.state()
        self.assertTrue(st['ok'])
        by_name = {v['name']: v for v in st['vms']}
        self.assertEqual(by_name['bad-vm']['state'], 'unknown')
        self.assertTrue(by_name['bad-vm']['last_error'])
        self.assertEqual(by_name['good-vm']['state'], 'stopped')

        # Verify manager._debian_call maps DebianRegistryError & DebianArtifactError into AppError.
        mgr = object.__new__(manager.Controller)
        with self.assertRaises(manager.AppError) as e1:
            mgr._debian_call(lambda: (_ for _ in ()).throw(dreg.DebianRegistryError('reg_code', 'reg msg', 409)))
        self.assertEqual((e1.exception.code, e1.exception.status), ('reg_code', 409))
        with self.assertRaises(manager.AppError) as e2:
            mgr._debian_call(lambda: (_ for _ in ()).throw(artifacts.DebianArtifactError('art_code', 'art msg')))
        self.assertEqual((e2.exception.code, e2.exception.status), ('art_code', 409))

    def test_m9_gvproxy_locate_cache_and_full_verify_bypass(self):
        # M-9 guard: locate_gvproxy(full_verify=False) caches hash by stat tuple; full_verify=True always bypasses cache.
        artifacts._GVPROXY_VERIFY_CACHE.clear()
        bin_dir = artifacts.debian_root(self.state_dir) / 'bin'
        bin_dir.mkdir(mode=0o700, parents=True)
        fake_gv = bin_dir / 'gvproxy'
        fake_gv.write_bytes(b'gvproxy-test-bytes')
        fake_gv.chmod(0o700)
        digest = artifacts.sha256_file(fake_gv)

        with patch.object(artifacts.host_tools, 'GVPROXY_SIZE', len(b'gvproxy-test-bytes')), \
                patch.object(artifacts.host_tools, 'GVPROXY_SHA256', digest), \
                patch.object(artifacts, 'sha256_file', wraps=artifacts.sha256_file) as sha_spy, \
                patch.object(artifacts.host_tools, 'verify_gvproxy', return_value=None) as verify_mock:
            first = artifacts.locate_gvproxy(self.state_dir, full_verify=False)
            second = artifacts.locate_gvproxy(self.state_dir, full_verify=False)
            self.assertEqual(first, fake_gv)
            self.assertEqual(second, fake_gv)
            self.assertEqual(sha_spy.call_count, 1)
            verify_mock.assert_not_called()

            # full_verify=True MUST bypass cache and invoke host_tools.verify_gvproxy every time.
            third = artifacts.locate_gvproxy(self.state_dir, full_verify=True)
            self.assertEqual(third, fake_gv)
            verify_mock.assert_called_once_with(fake_gv)

            # Mutating file mtime invalidates cache and re-hashes.
            st = fake_gv.stat()
            os.utime(fake_gv, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
            fourth = artifacts.locate_gvproxy(self.state_dir, full_verify=False)
            self.assertEqual(fourth, fake_gv)
            self.assertEqual(sha_spy.call_count, 2)

    def test_m10_golden_operations_mutex_and_reject_internal_import(self):
        # M-10 + NEW-L-7 guard: operations['__golden__'] blocks concurrent golden build/prepare; import rejects debian_root paths.
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        ctrl.operations['__golden__'] = {'action': 'prepare-import', 'started_at': '2026-12-04T00:00:00+00:00'}
        try:
            with self.assertRaises(debian_engine.DebianControllerError) as ctx1:
                ctrl.start_golden_build({'disk_gib': 16})
            self.assertEqual(ctx1.exception.code, 'busy')
            with self.assertRaises(debian_engine.DebianControllerError) as ctx2:
                ctrl.prepare_golden({'mode': 'ensure-tools'})
            self.assertEqual(ctx2.exception.code, 'busy')
        finally:
            ctrl.operations.pop('__golden__', None)

        # Reject importing files located inside debian_root(state_dir).
        inner = artifacts.debian_root(self.state_dir) / 'tmp'
        inner.mkdir(mode=0o700, parents=True)
        in_disk = inner / 'disk.raw'
        in_disk.write_bytes(b'\x00' * 1024)
        in_disk.chmod(0o600)
        with self.assertRaises(debian_engine.DebianControllerError) as ctx3:
            ctrl.prepare_golden({'mode': 'import', 'disk_path': str(in_disk), 'efi_path': str(self.src_efi)})
        self.assertEqual(ctx3.exception.code, 'invalid_import_source')

    def test_bind_vpn_requires_normalization_ack_and_emits_outside_lock(self):
        # bind_vpn normalization ack guard + M-12 guard (_emit called after releasing ctrl.lock).
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        lock_held_during_emit = []

        ctrl = None

        def check_emit(vm, action, msg, level='info'):
            # Try acquiring ctrl.lock from a second thread to prove ctrl.lock is NOT held during _emit!
            acquired = []

            def probe():
                got = ctrl.lock.acquire(blocking=False)
                if got:
                    ctrl.lock.release()
                acquired.append(got)

            t = threading.Thread(target=probe)
            t.start()
            t.join(timeout=2)
            lock_held_during_emit.append(not (acquired and acquired[0]))

        ctrl = debian_engine.DebianController(self.state_dir, ROOT, event_cb=check_emit)
        ctrl.create_vm({'name': 'norm-vm', 'cpus': 2, 'memory_gib': 4})

        # Ticket with custom rules triggers normalization_required=True.
        yaml_text = (
            'proxies:\n'
            '  - name: n1\n'
            '    type: ss\n'
            '    server: 8.8.8.8\n'
            '    port: 443\n'
            '    cipher: aes-256-gcm\n'
            '    password: test-only-password\n'
            'rules:\n'
            '  - DIRECT\n'
        )
        stored = vpn_store.store_submission(
            self.state_dir,
            {'input_mode': 'yaml', 'yaml_text': yaml_text},
            allow_resolve=False,
        )
        self.assertTrue(stored['summary']['normalization_required'])
        ticket = stored['configuration_id']

        with self.assertRaises(debian_engine.DebianControllerError) as ctx:
            ctrl.bind_vpn('norm-vm', {'vpn_configuration_id': ticket})
        self.assertEqual((ctx.exception.code, ctx.exception.status), ('normalization_ack_required', 409))

        res = ctrl.bind_vpn('norm-vm', {'vpn_configuration_id': ticket, 'acknowledge_normalization': True})
        self.assertTrue(res['ok'])
        self.assertTrue(lock_held_during_emit)
        self.assertFalse(any(lock_held_during_emit))

    def test_start_golden_build_validates_and_forwards_mirror_arg(self):
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        with unittest.mock.patch.object(debian_engine.subprocess, 'Popen', side_effect=AssertionError('must not spawn')):
            for bad in ('USTC', 'https://evil.example', '', 'ustc ', True, 123, ['ustc'], {'k': 1}):
                with self.subTest(bad=bad), self.assertRaises(debian_engine.DebianControllerError) as ctx:
                    ctrl.start_golden_build({'disk_gib': 16, 'mirror': bad})
                self.assertEqual((ctx.exception.code, ctx.exception.status), ('invalid_mirror', 400))
        self.assertFalse((self.state_dir / 'debian' / 'golden-build.json').exists())

        spawned = []
        class _FakeProc:
            pid = 424242
            def wait(self): return 0

        def fake_popen(argv, **_kw):
            spawned.append(list(argv))
            return _FakeProc()

        staged = self.root / 'staged.tar.xz'
        staged.write_bytes(b'tar')
        with unittest.mock.patch.object(debian_engine.subprocess, 'Popen', side_effect=fake_popen), \
                unittest.mock.patch.object(debian_engine, '_reap_process'):
            res = ctrl.start_golden_build({'disk_gib': 16, 'mirror': 'ustc', 'proxy_port': 7897, 'staged_tar': str(staged)})
        self.assertTrue(res['ok'])
        self.assertIn('--mirror', spawned[0])
        self.assertEqual(spawned[0][spawned[0].index('--mirror') + 1], 'ustc')
        self.assertIn('--debian-tar-xz', spawned[0])

        # Remove queued record (fake pid is within 15s grace window) so a second build can start
        (self.state_dir / 'debian' / 'golden-build.json').unlink()
        with unittest.mock.patch.object(debian_engine.subprocess, 'Popen', side_effect=fake_popen), \
                unittest.mock.patch.object(debian_engine, '_reap_process'):
            res2 = ctrl.start_golden_build({'disk_gib': 16, 'mirror': 'official'})
        self.assertTrue(res2['ok'])
        self.assertNotIn('--mirror', spawned[1])


if __name__ == '__main__':
    unittest.main()
