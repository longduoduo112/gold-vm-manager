"""Isolated unit, security, and HTTP API tests for the native Debian 13 VZ engine.

Run: python3 -B -m unittest discover -s tests -p test_debian_engine.py -v
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import debian_artifacts as artifacts
import debian_engine
import debian_launcher
import debian_registry as dreg
import install_app
import manager
import packet_policy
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


class PacketPolicyVNCManagementTests(unittest.TestCase):
    GUEST_MAC = '52:54:00:12:34:56'
    GW_MAC = '5a:94:ef:e4:0c:dd'

    def test_management_ports_validation(self):
        with self.assertRaises(ValueError):
            packet_policy.PacketPolicy(self.GUEST_MAC, [('tcp', '8.8.8.8', 443)], management_ports=())
        with self.assertRaises(ValueError):
            packet_policy.PacketPolicy(self.GUEST_MAC, [('tcp', '8.8.8.8', 443)], management_ports=(53,))
        with self.assertRaises(ValueError):
            packet_policy.PacketPolicy(self.GUEST_MAC, [('tcp', '8.8.8.8', 443)], management_ports=(22, 80, 443, 5901, 8080))

    def test_gateway_initiated_vnc_allowed_and_host_proxy_blocked(self):
        pol = packet_policy.PacketPolicy(
            self.GUEST_MAC,
            [('tcp', '8.8.8.8', 443)],
            allow_management=True,
            management_ports=(5901,),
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

    def test_offline_vnc_policy_blocks_all_external_egress(self):
        pol = debian_launcher._offline_policy(self.GUEST_MAC)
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
        self.root = Path(tempfile.mkdtemp(prefix='gold-deb-test-', dir='/tmp')).resolve(strict=True)
        self.root.chmod(0o700)
        self.addCleanup(lambda: shutil.rmtree(self.root, ignore_errors=True))
        self.home = self.root / 'home'
        self.state_dir = self.home / 'state'
        self.share_dir = self.home / 'work'
        for d in (self.home, self.state_dir, self.share_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)

        # Create sparse valid golden disk (600 MiB logical, ~0 MiB allocated) + efi vars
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

    def test_import_golden_and_create_vm_with_vpn_and_shares(self):
        meta = artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        self.assertEqual(meta['os'], 'debian-13-arm64')
        self.assertTrue(artifacts.golden_status(self.state_dir, source_dir=ROOT)['golden_ready'])

        ticket = self._issue_vpn_ticket()
        vm1 = dreg.create_debian_vm(
            self.state_dir,
            name='deb-alpha',
            cpus=4,
            memory_gib=4,
            vpn_configuration_id=ticket,
            existing_other_names={'gold'},
        )
        self.assertEqual(vm1['engine'], 'debian-vz')
        self.assertEqual(vm1['vnc_port'], 5910)
        self.assertTrue(vm1['vpn_configured'])

        # Check Mihomo config excludes gvproxy subnet 192.168.127.0/24 so VNC works alongside strict TUN
        vdir = dreg.vm_dir(self.state_dir, vm1['vm_id'])
        mcfg = json.loads((vdir / 'mihomo-config.json').read_text(encoding='utf-8'))
        self.assertEqual(mcfg['rules'], ['MATCH,PROXY'])
        self.assertIn('192.168.127.0/24', mcfg['tun']['route-exclude-address'])

        # Reject duplicate name colliding with macOS Tart VM
        with self.assertRaises(dreg.DebianRegistryError) as ctx:
            dreg.create_debian_vm(self.state_dir, name='Gold', existing_other_names={'gold'})
        self.assertEqual(ctx.exception.code, 'name_exists')

        # Second VM gets next VNC port and distinct MAC
        vm2 = dreg.create_debian_vm(self.state_dir, name='deb-beta')
        self.assertEqual(vm2['vnc_port'], 5911)
        self.assertNotEqual(vm1['mac'], vm2['mac'])

        # Share validation enforces write acknowledgement for rw
        with self.assertRaises(dreg.DebianRegistryError) as ctx:
            dreg.save_debian_shares(
                self.state_dir,
                'deb-alpha',
                [{'name': 'work', 'path': str(self.share_dir), 'read_only': False, 'enabled': True}],
                acknowledge_write=False,
            )
        self.assertEqual(ctx.exception.code, 'write_ack_required')

        saved = dreg.save_debian_shares(
            self.state_dir,
            'deb-alpha',
            [{'name': 'work', 'path': str(self.share_dir), 'read_only': False, 'enabled': True}],
            acknowledge_write=True,
        )
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]['name'], 'work')

        # Deletion requires exact confirmation
        with self.assertRaises(dreg.DebianRegistryError):
            dreg.delete_debian_vm(self.state_dir, 'deb-beta', confirm_name='wrong', acknowledge_erase=True)
        dreg.delete_debian_vm(self.state_dir, 'deb-beta', confirm_name='deb-beta', acknowledge_erase=True)
        self.assertNotIn('deb-beta', dreg.load_debian_registry(self.state_dir)['vms'])

    def test_controller_fail_closed_without_vpn_or_mihomo(self):
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        ctrl.create_vm({'name': 'deb-clean', 'cpus': 2, 'memory_gib': 4})
        with self.assertRaises(debian_engine.DebianControllerError) as ctx:
            ctrl.action('deb-clean', {'action': 'start', 'network_mode': 'protected'})
        self.assertEqual(ctx.exception.code, 'vpn_required')

        ticket = self._issue_vpn_ticket()
        ctrl.bind_vpn('deb-clean', {'vpn_configuration_id': ticket})
        with self.assertRaises(debian_engine.DebianControllerError) as ctx:
            ctrl.action('deb-clean', {'action': 'start', 'network_mode': 'protected'})
        self.assertEqual(ctx.exception.code, 'mihomo_missing')

    def test_mihomo_tampered_staged_archive_rejected(self):
        bad = self.root / 'bad.gz'
        bad.write_bytes(b'not-a-valid-mihomo-release')
        bad.chmod(0o600)
        with self.assertRaises(artifacts.DebianArtifactError) as ctx:
            artifacts.ensure_mihomo_linux(self.state_dir, allow_download=False, staged_gz=bad)
        self.assertEqual(ctx.exception.code, 'mihomo_digest_mismatch')

    def test_install_app_package_closure_passes(self):
        snap = install_app.source_snapshot()
        self.assertIn('debian_engine.py', snap)
        self.assertIn('GoldDebianVM.swift', snap)
        self.assertIn('static/debian.js', snap)
        self.assertIn('static/debian.css', snap)

    def test_http_routes_auth_and_static_assets(self):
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

        # Unauthenticated GET /api/debian/state -> 401
        status, _, _ = _http('GET', '/api/debian/state', auth=False)
        self.assertEqual(status, 401)

        # Authenticated GET /api/debian/state -> 200
        status, _, raw = _http('GET', '/api/debian/state')
        self.assertEqual(status, 200)
        body = json.loads(raw.decode('utf-8'))
        self.assertTrue(body['ok'])
        self.assertTrue(body['engine']['golden_ready'])
        self.assertIsNone(body['golden_build'])

        # Static /debian.js served with CSP header
        status, hdrs, _ = _http('GET', '/debian.js', auth=False)
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self'", hdrs.get('Content-Security-Policy', ''))

        # Authenticated POST /api/debian/vms/create -> 200
        status, _, raw = _http('POST', '/api/debian/vms/create', {'name': 'http-deb-1', 'cpus': 2, 'memory_gib': 4})
        self.assertEqual(status, 200)
        created = json.loads(raw.decode('utf-8'))
        self.assertEqual(created['vm']['name'], 'http-deb-1')

        # POST /api/debian/vms/http-deb-1/shares (rw without ack -> 400, with ack -> 200)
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
        saved_shares = json.loads(raw.decode('utf-8'))
        self.assertEqual(saved_shares['shares'][0]['name'], 'work')

        # POST /api/debian/golden/build -> 202 with mocked builder worker & gvproxy
        gv = self.state_dir / 'tools' / 'gv' / 'gvproxy-darwin'
        gv.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        gv.write_bytes(b'#!/bin/sh\n')
        gv.chmod(0o700)
        fake_proc = type('FakeProc', (), {'pid': os.getpid()})()
        with patch.object(artifacts, '_has_quarantine', return_value=False), \
                patch.object(debian_engine.subprocess, 'Popen', return_value=fake_proc) as popen_mock, \
                patch.object(ctrl, '_builder_alive', return_value=True):
            status, _, raw = _http('POST', '/api/debian/golden/build', {'disk_gib': 16, 'proxy_port': 7897})
            self.assertEqual(status, 202)
            started = json.loads(raw.decode('utf-8'))
            self.assertEqual(started['job']['phase'], 'queued')
            self.assertTrue(started['job']['active'])
            argv = popen_mock.call_args.args[0]
            self.assertIn('--status-file', argv)
            self.assertIn('--proxy-port', argv)
            self.assertIn('7897', argv)

            # Concurrent second build while active -> 409 busy
            status, _, _ = _http('POST', '/api/debian/golden/build', {'disk_gib': 16, 'proxy_port': 7897})
            self.assertEqual(status, 409)

        # Once worker is dead, golden_build reports interrupted instead of stuck active
        with patch.object(ctrl, '_builder_alive', return_value=False):
            st = ctrl.state()
            self.assertEqual(st['golden_build']['phase'], 'interrupted')
            self.assertFalse(st['golden_build']['active'])

    def test_golden_build_rejects_invalid_inputs(self):
        ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        with self.assertRaises(debian_engine.DebianControllerError):
            ctrl.start_golden_build({'disk_gib': 5})
        with self.assertRaises(debian_engine.DebianControllerError):
            ctrl.start_golden_build({'proxy_port': 80})
        with self.assertRaises(debian_engine.DebianControllerError) as ctx:
            ctrl.start_golden_build({'disk_gib': 16})
        self.assertEqual(ctx.exception.code, 'gvproxy_missing')


if __name__ == '__main__':
    unittest.main()
