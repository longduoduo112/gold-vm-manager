"""Pure-logic, cross-platform (Linux & macOS) unit tests for W1 fixes:
- H-1: DebianBuildPacketPolicy + builder packet filter integration
- H-3: Golden image identity scrubbing & safe log cleanup
- M-5 / M-6 / L-9 / L-10 / L-12 / NEW-L-9: Builder signals, lock, proxy pass-through,
  sparse tar streaming, failure log preservation, timeouts, --services removal
- M-3 / M-7 / M-13 / NEW-M-2 / NEW-L-1 / NEW-L-3 / NEW-L-4 / NEW-L-6 / L-8 / L-11 / L-12 / Opt 1-2:
  Launcher lock backoff, early signal registration, vnc_ready secret cleanup,
  gvproxy listener verification & vnc_port_in_use, ACPI 20s x5 retry, offline tz/clock,
  TigerVNC BlacklistThreshold=0, IME 300s cap, Mihomo failure scan, graceful backend failure
- M-14: GoldDebianVM.swift bounded 8 MiB serial.log Pipe + continuous drain check

Run: python3 -m unittest tests/test_debian_builder_and_launcher.py -v
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import debian_artifacts as artifacts
import debian_builder
import debian_launcher
import debian_policy
import debian_registry as dreg
import managed_registry
import packet_policy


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
    payload: bytes = b'',
) -> bytes:
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    tcp_no_csum = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    pseudo = src_b + dst_b + struct.pack('!BBH', 0, 6, len(tcp_no_csum))
    tcp_csum = _checksum(pseudo + tcp_no_csum)
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 65535, tcp_csum, 0) + payload
    total_len = 20 + len(tcp)
    ip_no_csum = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 1, 0, 64, 6, 0, src_b, dst_b)
    ip_csum = _checksum(ip_no_csum)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 1, 0, 64, 6, ip_csum, src_b, dst_b)
    return dst_mac + src_mac + b'\x08\x00' + ip + tcp


def _udp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b'hello',
) -> bytes:
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    udp_len = 8 + len(payload)
    udp_no_csum = struct.pack('!HHHH', sport, dport, udp_len, 0) + payload
    pseudo = src_b + dst_b + struct.pack('!BBH', 0, 17, udp_len)
    udp_csum = _checksum(pseudo + udp_no_csum) or 0xffff
    udp = struct.pack('!HHHH', sport, dport, udp_len, udp_csum) + payload
    total_len = 20 + len(udp)
    ip_no_csum = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 1, 0, 64, 17, 0, src_b, dst_b)
    ip_csum = _checksum(ip_no_csum)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 1, 0, 64, 17, ip_csum, src_b, dst_b)
    return dst_mac + src_mac + b'\x08\x00' + ip + udp


def _arp_frame(
    eth_src: bytes,
    eth_dst: bytes,
    op: int,
    sha: bytes,
    spa: str,
    tha: bytes,
    tpa: str,
) -> bytes:
    body = struct.pack(
        '!HHBBH6s4s6s4s',
        1, 0x0800, 6, 4, op,
        sha, ipaddress.IPv4Address(spa).packed,
        tha, ipaddress.IPv4Address(tpa).packed,
    )
    return eth_dst + eth_src + b'\x08\x06' + body


def _dhcp_discover_frame(guest_mac: bytes, xid: int = 0x12345678) -> bytes:
    bootp = bytearray(240)
    bootp[0] = 1  # BOOTREQUEST
    bootp[1:4] = b'\x01\x06\x00'
    struct.pack_into('!I', bootp, 4, xid)
    bootp[28:34] = guest_mac
    bootp[236:240] = b'\x63\x82\x53\x63'
    options = bytes([53, 1, 1, 255])  # DHCPDISCOVER + END
    return _udp_frame(guest_mac, packet_policy.BROADCAST_MAC, '0.0.0.0', '255.255.255.255', 68, 67, bytes(bootp) + options)


def _ipv6_frame(src_mac: bytes, dst_mac: bytes) -> bytes:
    # Minimal Ethernet + 40-byte IPv6 header
    ipv6_hdr = struct.pack('!IHBB', 0x60000000, 0, 6, 64) + (b'\x00' * 15 + b'\x01') + (b'\x20\x01' + b'\x00' * 14)
    return dst_mac + src_mac + b'\x86\xdd' + ipv6_hdr


class DebianBuildPacketPolicyTests(unittest.TestCase):
    GUEST_MAC_STR = debian_builder.GUEST_MAC
    GW_MAC_STR = '5a:94:ef:e4:0c:dd'
    GUEST_MAC = bytes.fromhex(GUEST_MAC_STR.replace(':', ''))
    GW_MAC = bytes.fromhex(GW_MAC_STR.replace(':', ''))

    def test_invalid_proxy_port_rejected(self):
        for bad in (0, 53, 80, 1023, 65536, -1, True, '7897'):
            with self.assertRaises(ValueError):
                debian_policy.DebianBuildPacketPolicy(proxy_port=bad)  # type: ignore[arg-type]

    def test_allows_arp_dhcp_gateway_dns_and_public_unicast(self):
        pol = debian_policy.DebianBuildPacketPolicy(proxy_port=None)

        # ARP to gateway allowed; ARP to hostIP denied when proxy_port is None
        self.assertTrue(pol.allow_outbound(_arp_frame(
            self.GUEST_MAC, packet_policy.BROADCAST_MAC, 1,
            self.GUEST_MAC, '192.168.127.2', packet_policy.ZERO_MAC, '192.168.127.1',
        )))
        self.assertFalse(pol.allow_outbound(_arp_frame(
            self.GUEST_MAC, packet_policy.BROADCAST_MAC, 1,
            self.GUEST_MAC, '192.168.127.2', packet_policy.ZERO_MAC, '192.168.127.254',
        )))

        # DHCP discover allowed
        self.assertTrue(pol.allow_outbound(_dhcp_discover_frame(self.GUEST_MAC)))

        # Gateway UDP DNS (:53) + reply allowed
        self.assertTrue(pol.allow_outbound(_udp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '192.168.127.1', 51000, 53, b'dnsq',
        )))
        self.assertTrue(pol.allow_inbound(_udp_frame(
            self.GW_MAC, self.GUEST_MAC, '192.168.127.1', '192.168.127.2', 53, 51000, b'dnsa',
        )))

        # Gateway TCP DNS (:53) + SYN-ACK reply allowed
        self.assertTrue(pol.allow_outbound(_tcp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '192.168.127.1', 51001, 53,
            flags=packet_policy.SYN, seq=10,
        )))
        self.assertTrue(pol.allow_inbound(_tcp_frame(
            self.GW_MAC, self.GUEST_MAC, '192.168.127.1', '192.168.127.2', 53, 51001,
            flags=packet_policy.SYN | packet_policy.ACK, seq=20, ack=11,
        )))

        # Gateway non-53 port denied
        self.assertFalse(pol.allow_outbound(_tcp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '192.168.127.1', 51002, 22,
        )))

        # Public global unicast IPv4 TCP + reply allowed (e.g., Debian CDN / Anthropic)
        self.assertTrue(pol.allow_outbound(_tcp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '151.101.0.204', 52000, 443,
            flags=packet_policy.SYN, seq=100,
        )))
        self.assertTrue(pol.allow_inbound(_tcp_frame(
            self.GW_MAC, self.GUEST_MAC, '151.101.0.204', '192.168.127.2', 443, 52000,
            flags=packet_policy.SYN | packet_policy.ACK, seq=200, ack=101,
        )))

        # Public global unicast IPv4 UDP + reply allowed
        self.assertTrue(pol.allow_outbound(_udp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '1.1.1.1', 52001, 443, b'quic',
        )))
        self.assertTrue(pol.allow_inbound(_udp_frame(
            self.GW_MAC, self.GUEST_MAC, '1.1.1.1', '192.168.127.2', 443, 52001, b'resp',
        )))

        # Unsolicited inbound from public IP denied
        self.assertFalse(pol.allow_inbound(_tcp_frame(
            self.GW_MAC, self.GUEST_MAC, '1.1.1.1', '192.168.127.2', 443, 59999,
            flags=packet_policy.SYN, seq=1,
        )))

    def test_blocks_host_ip_without_proxy_port_and_allows_only_pinned_tcp_proxy_port(self):
        pol_no_proxy = debian_policy.DebianBuildPacketPolicy(proxy_port=None)
        self.assertFalse(pol_no_proxy.allow_outbound(_tcp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '192.168.127.254', 41000, 7897,
        )))

        pol_proxy = debian_policy.DebianBuildPacketPolicy(proxy_port=7897)
        # ARP for hostIP allowed when proxy_port is set
        self.assertTrue(pol_proxy.allow_outbound(_arp_frame(
            self.GUEST_MAC, packet_policy.BROADCAST_MAC, 1,
            self.GUEST_MAC, '192.168.127.2', packet_policy.ZERO_MAC, '192.168.127.254',
        )))
        self.assertTrue(pol_proxy.allow_inbound(_arp_frame(
            self.GW_MAC, self.GUEST_MAC, 2,
            self.GW_MAC, '192.168.127.254', self.GUEST_MAC, '192.168.127.2',
        )))

        # TCP to hostIP:7897 + SYN-ACK + ACK allowed
        self.assertTrue(pol_proxy.allow_outbound(_tcp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '192.168.127.254', 41001, 7897,
            flags=packet_policy.SYN, seq=500,
        )))
        self.assertTrue(pol_proxy.allow_inbound(_tcp_frame(
            self.GW_MAC, self.GUEST_MAC, '192.168.127.254', '192.168.127.2', 7897, 41001,
            flags=packet_policy.SYN | packet_policy.ACK, seq=900, ack=501,
        )))
        self.assertTrue(pol_proxy.allow_outbound(_tcp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '192.168.127.254', 41001, 7897,
            flags=packet_policy.ACK, seq=501, ack=901,
        )))

        # Other TCP ports on hostIP denied
        for port in (22, 80, 443, 7890, 7898, 8080):
            self.assertFalse(pol_proxy.allow_outbound(_tcp_frame(
                self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '192.168.127.254', 41010, port,
            )), f'expected hostIP:{port} TCP to be blocked')

        # UDP to hostIP:7897 denied (TCP only!)
        self.assertFalse(pol_proxy.allow_outbound(_udp_frame(
            self.GUEST_MAC, self.GW_MAC, '192.168.127.2', '192.168.127.254', 41011, 7897,
        )))

    def test_blocks_rfc1918_loopback_link_local_cgnat_multicast_broadcast_and_ipv6(self):
        pol = debian_policy.DebianBuildPacketPolicy(proxy_port=7897)
        blocked_ips = [
            '10.0.0.1',
            '10.255.255.254',
            '172.16.0.1',
            '172.31.255.254',
            '192.168.1.1',
            '192.168.127.3',
            '127.0.0.1',
            '127.0.0.53',
            '169.254.169.254',
            '169.254.0.1',
            '100.64.0.1',
            '100.127.255.254',
            '224.0.0.1',
            '239.255.255.250',
            '255.255.255.255',
            '0.0.0.1',
        ]
        for idx, dst_ip in enumerate(blocked_ips):
            self.assertFalse(
                pol.allow_outbound(_tcp_frame(self.GUEST_MAC, self.GW_MAC, '192.168.127.2', dst_ip, 43000 + idx, 443)),
                f'expected TCP to {dst_ip} to be dropped',
            )
            self.assertFalse(
                pol.allow_outbound(_udp_frame(self.GUEST_MAC, self.GW_MAC, '192.168.127.2', dst_ip, 44000 + idx, 443)),
                f'expected UDP to {dst_ip} to be dropped',
            )

        # IPv6 dropped both directions
        self.assertFalse(pol.allow_outbound(_ipv6_frame(self.GUEST_MAC, self.GW_MAC)))
        self.assertFalse(pol.allow_inbound(_ipv6_frame(self.GW_MAC, self.GUEST_MAC)))
        snap = pol.snapshot()
        self.assertGreater(snap['counters']['out.dropped'], 0)
        self.assertGreater(snap['counters']['drop.ethertype'], 0)


class DebianBuilderFixesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='gold-w1-builder-')).resolve(strict=True)
        self.root.chmod(0o700)
        self.addCleanup(lambda: shutil.rmtree(self.root, ignore_errors=True))
        self.state_dir = self.root / 'state'
        self.state_dir.mkdir(mode=0o700)

    def test_builder_script_identity_reset_and_proxy_passthrough(self):
        script = debian_builder._build_builder_script(proxy_port=7897)
        # H-3 checks
        self.assertIn('truncate -s 0 /etc/machine-id', script)
        self.assertIn('rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed /etc/ssh/ssh_host_*', script)
        self.assertIn('cloud-init clean --logs --machine-id', script)
        self.assertIn('/home/golduser/.cache', script)
        self.assertIn('/tmp/*', script)
        self.assertIn('find /var/log -type f -delete', script)
        self.assertNotIn('rm -rf /var/log/*', script)
        # Ensure identity reset happens before final poweroff
        self.assertLess(script.index('truncate -s 0 /etc/machine-id'), script.rindex('poweroff'))

        # M-6 checks: proxy env forwarded via runuser, not stripped by su -
        expected_runuser = (
            'runuser -u golduser -- env '
            'http_proxy="${http_proxy:-}" https_proxy="${https_proxy:-}" '
            'HTTP_PROXY="${HTTP_PROXY:-}" HTTPS_PROXY="${HTTPS_PROXY:-}" '
            'no_proxy="${no_proxy:-}" NO_PROXY="${NO_PROXY:-}" '
            "bash -c 'curl -fsSL --connect-timeout 30 --max-time 300 https://claude.ai/install.sh | bash'"
        )
        self.assertIn(expected_runuser, script)
        self.assertNotIn("su - golduser -c 'curl", script)
        self.assertIn('http://192.168.127.254:7897', script)

    def test_extract_sparse_disk_raw_single_pass_and_isfile_guard(self):
        tar_path = self.root / 'img.tar.xz'
        dst_disk = self.root / 'disk.raw'
        chunk_a = b'A' * 4096
        zero_gap = b'\x00' * (256 * 1024)
        chunk_b = b'B' * 4096
        payload = chunk_a + zero_gap + chunk_b

        with tarfile.open(tar_path, 'w:xz') as tf:
            info = tarfile.TarInfo('disk.raw')
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))

        debian_builder._extract_sparse_disk_raw(tar_path, dst_disk, disk_gib=1)
        st = dst_disk.stat()
        self.assertEqual(st.st_size, 1024 ** 3)
        with dst_disk.open('rb') as f:
            self.assertEqual(f.read(4096), chunk_a)
            f.seek(4096 + len(zero_gap))
            self.assertEqual(f.read(4096), chunk_b)

        # Non-regular disk.raw (symlink) must be rejected fail-closed
        bad_tar = self.root / 'bad.tar.xz'
        with tarfile.open(bad_tar, 'w:xz') as tf:
            sym = tarfile.TarInfo('disk.raw')
            sym.type = tarfile.SYMTYPE
            sym.linkname = '/etc/passwd'
            tf.addfile(sym)
        with self.assertRaises(artifacts.DebianArtifactError) as ctx:
            debian_builder._extract_sparse_disk_raw(bad_tar, self.root / 'out2.raw', disk_gib=1)
        self.assertEqual(ctx.exception.code, 'invalid_disk_raw')

    def test_preserve_failure_logs_truncates_to_1mib_with_0600_mode(self):
        work = self.root / 'work'
        gvm_out = work / 'out'
        work.mkdir(mode=0o700)
        gvm_out.mkdir(mode=0o700)

        big = b'X' * (1024 * 1024 + 5000) + b'TAIL_MARKER'
        (gvm_out / 'build.log').write_bytes(big)
        (work / 'serial.log').write_bytes(b'serial-hello\n')
        (work / 'gvproxy.log').write_bytes(b'gvproxy-err\n')

        saved = debian_builder._preserve_failure_logs(self.state_dir, work, gvm_out, 'job12345')
        self.assertEqual(len(saved), 3)
        by_suffix = {p.name.split('-', 3)[-1]: p for p in saved}
        for p in saved:
            self.assertEqual(p.parent, self.state_dir / 'logs')
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        build_saved = by_suffix['build.log'].read_bytes()
        self.assertEqual(len(build_saved), debian_builder.MAX_PRESERVED_LOG_BYTES)
        self.assertTrue(build_saved.endswith(b'TAIL_MARKER'))
        self.assertEqual(by_suffix['serial.log'].read_bytes(), b'serial-hello\n')
        self.assertEqual(by_suffix['gvproxy.log'].read_bytes(), b'gvproxy-err\n')

    def test_build_lock_and_stale_dir_cleanup(self):
        fd = debian_builder._acquire_build_lock(self.state_dir)
        try:
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                debian_builder._acquire_build_lock(self.state_dir)
            self.assertEqual(ctx.exception.code, 'build_in_progress')
        finally:
            os.close(fd)

        tmp_root = artifacts.tmp_root(self.state_dir)
        stale = tmp_root / 'gold-deb-builder-old1'
        stale.mkdir(mode=0o700)
        locked_dir = tmp_root / 'gold-deb-builder-active1'
        locked_dir.mkdir(mode=0o700)
        lfd = os.open(str(locked_dir / 'build.lock'), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            removed = debian_builder._cleanup_stale_builder_dirs(tmp_root)
            self.assertEqual(removed, 1)
            self.assertFalse(stale.exists())
            self.assertTrue(locked_dir.exists())
        finally:
            os.close(lfd)

    def test_download_cancel_check_exits_cleanly_without_keyboard_interrupt(self):
        class _FakeResp:
            def __init__(self):
                self.reads = 0
            def read(self, _n):
                self.reads += 1
                return b'0' * 1024
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        calls = {'n': 0}
        def cancel_after_one():
            calls['n'] += 1
            return calls['n'] >= 2

        with patch.object(artifacts, 'pinned_urlopen', return_value=_FakeResp()):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                debian_builder.ensure_debian_base_tar(self.state_dir, cancel_check=cancel_after_one)
            self.assertEqual(ctx.exception.code, 'golden_build_cancelled')

    def test_builder_timeout_env_and_source_hygiene(self):
        with patch.dict(os.environ, {'GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS': '2400'}):
            self.assertEqual(debian_builder._build_timeout_seconds(), 2400.0)
        with patch.dict(os.environ, {'GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS': '10'}):
            self.assertEqual(debian_builder._build_timeout_seconds(), float(debian_builder.MIN_BUILD_TIMEOUT_SECONDS))
        with patch.dict(os.environ, {'GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS': '999999'}):
            self.assertEqual(debian_builder._build_timeout_seconds(), float(debian_builder.MAX_BUILD_TIMEOUT_SECONDS))

        src = (ROOT / 'debian_builder.py').read_text(encoding='utf-8')
        self.assertNotIn('--services', src)
        self.assertNotIn('约 4 分钟', src)
        self.assertIn('timeout=60', src)
        self.assertIn('DebianBuildPacketPolicy', src)

    def test_build_policy_still_drops_fake_ip_198_18_range_and_tun_gateway(self):
        policy = debian_policy.DebianBuildPacketPolicy(proxy_port=None)
        for target_ip in ('198.18.0.1', '198.18.5.45', '198.19.255.254'):
            syn = _tcp_frame(policy.guest_mac, policy.gateway_mac, '192.168.127.2', target_ip, 41234, 443, flags=packet_policy.SYN)
            self.assertFalse(policy.allow_outbound(syn), target_ip)
        self.assertEqual(policy.snapshot()['counters']['drop.non_public_ip'], 3)

    def test_fake_ip_preflight_detects_non_public_ipv4_without_proxy_port(self):
        fake_res = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('198.18.5.45', 443))]
        with patch.object(debian_builder.socket, 'getaddrinfo', return_value=fake_res):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                debian_builder._preflight_build_network(proxy_port=None)
            self.assertEqual(ctx.exception.code, 'fake_ip_dns_detected')

        public_res = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('151.101.2.132', 443))]
        with patch.object(debian_builder.socket, 'getaddrinfo', return_value=public_res):
            debian_builder._preflight_build_network(proxy_port=None)

    def test_proxy_preflight_validates_http_connect_200(self):
        class _FakeSock:
            def __init__(self, reply: bytes):
                self.reply = reply
                self.sent = b''
            def settimeout(self, _t): pass
            def sendall(self, data): self.sent += data
            def recv(self, _n):
                out, self.reply = self.reply, b''
                return out
            def close(self): pass

        ok_sock = _FakeSock(b'HTTP/1.1 200 Connection established\r\n\r\n')
        with patch.object(debian_builder.socket, 'create_connection', return_value=ok_sock):
            debian_builder._preflight_proxy_port(7897)
        self.assertIn(b'CONNECT deb.debian.org:443 HTTP/1.1', ok_sock.sent)

        bad_sock = _FakeSock(b'HTTP/1.1 407 Proxy Authentication Required\r\n\r\n')
        with patch.object(debian_builder.socket, 'create_connection', return_value=bad_sock):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                debian_builder._preflight_proxy_port(7897)
            self.assertEqual(ctx.exception.code, 'proxy_preflight_failed')

        with patch.object(debian_builder.socket, 'create_connection', side_effect=ConnectionRefusedError()):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                debian_builder._preflight_proxy_port(7897)
            self.assertEqual(ctx.exception.code, 'proxy_preflight_failed')

    def test_guest_marker_returns_empty_on_symlink_eloop(self):
        target = self.root / 'real.txt'
        target.write_text('STEP=gui_deps', encoding='utf-8')
        link = self.root / 'step.txt'
        link.symlink_to(target)
        self.assertEqual(debian_builder._guest_marker(link), '')
        self.assertEqual(debian_builder._safe_regular_size(link), -1)
        self.assertEqual(debian_builder._safe_regular_size(target), len('STEP=gui_deps'))

    def test_builder_script_hardening_trap_curlrc_apt_and_timeout(self):
        script = debian_builder._build_builder_script(proxy_port=7897)
        self.assertIn('set +e;', script)
        self.assertIn('poweroff -ff', script)
        self.assertIn('systemctl --no-block poweroff', script)
        self.assertIn('echo u > /proc/sysrq-trigger', script)
        self.assertIn('Acquire::https::Timeout "30";', script)
        self.assertIn('Acquire::ForceIPv4 "true";', script)
        self.assertIn('Acquire::Languages "none";', script)
        self.assertIn('DPkg::Lock::Timeout "600";', script)
        self.assertIn('systemctl stop --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service', script)
        self.assertIn("sed -i 's/^Types: deb deb-src$/Types: deb/' /etc/apt/sources.list.d/debian.sources", script)
        self.assertIn('/home/golduser/.curlrc', script)
        self.assertIn('speed-limit = 10240', script)
        self.assertIn('speed-time = 60', script)
        self.assertIn('timeout 900 runuser -u golduser', script)
        self.assertIn('rm -f /home/golduser/.curlrc', script)

    def test_format_build_diagnostics_includes_context_and_proxy_hint(self):
        msg = debian_builder._format_build_diagnostics(
            'Debian 13 母镜像构建超时，未发布不完整磁盘',
            last_step='正在准备桌面和 Chromium · 软件包下载 12.3%',
            avg_rate_mib=0.05,
            packet_stats={'counters': {'drop.non_public_ip': 21}},
            job_id='abcdef1234567890',
            proxy_port=None,
        )
        self.assertIn('最后阶段：正在准备桌面和 Chromium · 软件包下载 12.3%', msg)
        self.assertIn('0.05 MiB/s', msg)
        self.assertIn('non_public_ip=21', msg)
        self.assertIn('logs/debian-golden-abcdef1234567890-*', msg)
        self.assertIn('HTTP 端口', msg)

    def test_ensure_debian_gvproxy_forwards_loopback_proxy_and_cancel_check(self):
        cancel_fn = lambda: False
        fake_pkg = object()
        fake_bin = self.root / 'gvproxy-src'
        fake_bin.write_bytes(b'gvproxy')
        fake_receipt = type('R', (), {'executable_path': str(fake_bin)})()
        with patch.object(artifacts, 'locate_gvproxy', return_value=None), \
                patch.object(artifacts.host_artifacts, 'acquire', return_value=fake_pkg) as mock_acq, \
                patch.object(artifacts.host_tools, 'ensure_gvproxy', return_value=fake_receipt), \
                patch.object(artifacts.host_tools, 'verify_gvproxy'), \
                patch.object(artifacts.quarantine_policy, 'read', side_effect=artifacts.quarantine_policy.QuarantineError('none')):
            out = artifacts.ensure_debian_gvproxy(
                self.state_dir,
                allow_download=True,
                proxy_port=7897,
                cancel_check=cancel_fn,
            )
        self.assertTrue(out.is_file())
        mock_acq.assert_called_once_with(
            'podman-installer',
            self.state_dir / 'host-materials',
            loopback_proxy='http://127.0.0.1:7897',
            cancelled=cancel_fn,
            deadline_seconds=1800,
        )
        # Verify real host_artifacts._Budget accepts the default int deadline_seconds (P0-1 regression guard).
        passed_deadline = mock_acq.call_args.kwargs['deadline_seconds']
        self.assertIs(type(passed_deadline), int)
        artifacts.host_artifacts._Budget(passed_deadline, None, cancel_fn).check()
        # Real acquire with cancel_check=True must return golden_build_cancelled, never invalid-deadline.
        with self.assertRaises(artifacts.DebianArtifactError) as ctx:
            artifacts.ensure_debian_gvproxy(
                self.state_dir / 'fresh-state',
                allow_download=True,
                proxy_port=7897,
                cancel_check=lambda: True,
            )
        self.assertEqual(ctx.exception.code, 'golden_build_cancelled')

    def test_ensure_mihomo_linux_honors_cancel_check(self):
        class _FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, _n): return b'x' * 4096

        with patch.object(artifacts, 'pinned_urlopen', return_value=_FakeResp()):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                artifacts.ensure_mihomo_linux(self.state_dir, allow_download=True, cancel_check=lambda: True)
            self.assertEqual(ctx.exception.code, 'golden_build_cancelled')

    def test_validate_debian_mirror_strict_types_and_keys(self):
        self.assertEqual(artifacts.validate_debian_mirror(None), 'official')
        for key in ('official', 'ustc', 'nju', 'sjtu', 'tuna', 'aliyun'):
            self.assertEqual(artifacts.validate_debian_mirror(key), key)
        for bad in ('', 'USTC', ' ustc', 'ustc ', 'https://mirrors.ustc.edu.cn', True, False, 1, ['ustc']):
            with self.subTest(bad=bad), self.assertRaises(artifacts.DebianArtifactError) as ctx:
                artifacts.validate_debian_mirror(bad)
            self.assertEqual(ctx.exception.code, 'invalid_mirror')

    def test_debian_cloud_image_candidates_invariants(self):
        for key in artifacts.DEBIAN_MIRRORS:
            cands = artifacts.debian_cloud_image_candidates(key)
            self.assertGreaterEqual(len(cands), 1)
            self.assertLessEqual(len(cands), 2)
            self.assertEqual(cands[-1][0], 'official')
            self.assertIs(cands[-1][1], artifacts.DEBIAN_13_IMAGE)
            for src_key, cand in cands:
                self.assertEqual(cand.size_bytes, artifacts.DEBIAN_13_IMAGE.size_bytes)
                self.assertEqual(cand.sha256, artifacts.DEBIAN_13_IMAGE.sha256)
                self.assertEqual(cand.filename, artifacts.DEBIAN_13_IMAGE.filename)
                if src_key != 'official':
                    host = artifacts.DEBIAN_MIRRORS[src_key].cloud_host
                    self.assertEqual(cand.allowed_hosts, (host,))
                    self.assertTrue(cand.url.startswith(f'https://{host}/debian-cdimage/cloud/'))
        self.assertEqual(len(artifacts.debian_cloud_image_candidates('official')), 1)
        self.assertEqual([k for k, _ in artifacts.debian_cloud_image_candidates('ustc')], ['ustc', 'official'])
        self.assertEqual([k for k, _ in artifacts.debian_cloud_image_candidates('tuna')], ['ustc', 'official'])
        self.assertEqual([k for k, _ in artifacts.debian_cloud_image_candidates('aliyun')], ['ustc', 'official'])

    def test_ensure_debian_base_tar_mirror_fallbacks_and_error_separation(self):
        import urllib.error
        payload = b'good-debian-13-image-bytes' * 64
        good_sha = hashlib.sha256(payload).hexdigest()
        tiny_official = artifacts.PinnedArtifact(
            key=artifacts.DEBIAN_13_IMAGE.key,
            version=artifacts.DEBIAN_13_IMAGE.version,
            url=artifacts.DEBIAN_13_IMAGE.url,
            size_bytes=len(payload),
            sha256=good_sha,
            filename=artifacts.DEBIAN_13_IMAGE.filename,
            allowed_hosts=artifacts.DEBIAN_13_IMAGE.allowed_hosts,
        )

        class _Resp:
            def __init__(self, body: bytes, *, status: int = 200, cl: int | None = None, url: str = '', fail_read=None):
                self._buf = io.BytesIO(body)
                self.status = status
                self.headers = {} if cl is None else {'Content-Length': str(cl)}
                self._url = url
                self._fail_read = fail_read
                self.read_calls = 0
            def geturl(self): return self._url
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n):
                self.read_calls += 1
                if self._fail_read is not None:
                    raise self._fail_read
                return self._buf.read(n)

        # 1. HTTP 404 on mirror -> falls back to official and succeeds
        with patch.object(artifacts, 'DEBIAN_13_IMAGE', tiny_official):
            sdir = self.root / 'fb-404'
            sdir.mkdir(mode=0o700)
            calls = []
            def fake_open(art, **_kw):
                calls.append(art.url)
                if len(calls) == 1:
                    raise urllib.error.HTTPError(art.url, 404, 'Not Found', {}, None)
                return _Resp(payload, cl=len(payload), url=art.url)
            with patch.object(artifacts, 'pinned_urlopen', side_effect=fake_open):
                path, src = debian_builder.ensure_debian_base_tar(sdir, mirror='ustc', return_source=True)
            self.assertEqual(src, 'official')
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(len(calls), 2)
            self.assertTrue(calls[0].startswith('https://mirrors.ustc.edu.cn/'))
            self.assertEqual(calls[1], tiny_official.url)

            # 2. Network read failures (IncompleteRead + OSError subclasses + disallowed_redirect) -> fall back to official
            for idx_err, read_err in enumerate((
                http.client.IncompleteRead(b'part'),
                ConnectionResetError(errno.ECONNRESET, 'reset'),
                TimeoutError(errno.ETIMEDOUT, 'timed out'),
                ssl.SSLError(1, 'tls eof'),
                artifacts.DebianArtifactError('disallowed_redirect', 'redirect'),
            )):
                with self.subTest(read_err=type(read_err).__name__):
                    sdir2 = self.root / f'fb-net-{idx_err}'
                    sdir2.mkdir(mode=0o700)
                    calls.clear()
                    def fake_net(art, _err=read_err, **_kw):
                        calls.append(art.url)
                        if len(calls) == 1:
                            if isinstance(_err, artifacts.DebianArtifactError):
                                raise _err
                            return _Resp(b'', cl=len(payload), url=art.url, fail_read=_err)
                        return _Resp(payload, cl=len(payload), url=art.url)
                    with patch.object(artifacts, 'pinned_urlopen', side_effect=fake_net):
                        path, src = debian_builder.ensure_debian_base_tar(sdir2, mirror='nju', return_source=True)
                    self.assertEqual(src, 'official')
                    self.assertEqual(len(calls), 2)
                    self.assertEqual(list(artifacts.cache_dir(sdir2).glob('*.part')), [])

            # 3. Bad Content-Length on mirror -> skips body read and falls back; missing CL streams & verifies SHA
            sdir3 = self.root / 'fb-cl'
            sdir3.mkdir(mode=0o700)
            bad_cl_resp = _Resp(b'<html>not found</html>', cl=22, url='https://mirrors.ustc.edu.cn/debian-cdimage/x')
            calls.clear()
            def fake_cl(art, **_kw):
                calls.append(art.url)
                if len(calls) == 1:
                    return bad_cl_resp
                return _Resp(payload, cl=None, url=art.url)
            with patch.object(artifacts, 'pinned_urlopen', side_effect=fake_cl):
                path, src = debian_builder.ensure_debian_base_tar(sdir3, mirror='ustc', return_source=True)
            self.assertEqual(bad_cl_resp.read_calls, 0)
            self.assertEqual(src, 'official')

            # 4. SHA mismatch on mirror -> cleans .part and falls back
            sdir4 = self.root / 'fb-sha'
            sdir4.mkdir(mode=0o700)
            calls.clear()
            def fake_sha(art, **_kw):
                calls.append(art.url)
                if len(calls) == 1:
                    return _Resp(b'Z' * len(payload), cl=len(payload), url=art.url)
                return _Resp(payload, cl=len(payload), url=art.url)
            with patch.object(artifacts, 'pinned_urlopen', side_effect=fake_sha):
                path, src = debian_builder.ensure_debian_base_tar(sdir4, mirror='sjtu', return_source=True)
            self.assertEqual(src, 'official')
            self.assertEqual(list(artifacts.cache_dir(sdir4).glob('*.part')), [])

            # 5. Cancelled mid-download on mirror -> stops immediately, cleans .part, never calls 2nd candidate
            sdir5 = self.root / 'fb-cancel'
            sdir5.mkdir(mode=0o700)
            calls.clear()
            flag = {'cancel': False}
            class _CancelAfterFirstRead(_Resp):
                def read(self, n):
                    data = super().read(n)
                    flag['cancel'] = True
                    return data
            def fake_cancel(art, **_kw):
                calls.append(art.url)
                return _CancelAfterFirstRead(payload, cl=len(payload), url=art.url)
            with patch.object(artifacts, 'pinned_urlopen', side_effect=fake_cancel):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    debian_builder.ensure_debian_base_tar(sdir5, mirror='ustc', cancel_check=lambda: flag['cancel'])
            self.assertEqual(ctx.exception.code, 'golden_build_cancelled')
            self.assertEqual(len(calls), 1)
            self.assertEqual(list(artifacts.cache_dir(sdir5).glob('*.part')), [])

            # 6. Disk write / fsync ENOSPC -> aborts immediately as debian_disk_write_failed, cleans .part, never falls back
            sdir6 = self.root / 'fb-enospc'
            sdir6.mkdir(mode=0o700)
            (sdir6 / 'debian').mkdir(mode=0o700)
            (sdir6 / 'debian' / 'cache').mkdir(mode=0o700)
            calls.clear()
            with patch.object(artifacts, 'pinned_urlopen', side_effect=lambda art, **_kw: (calls.append(art.url) or _Resp(payload, cl=len(payload), url=art.url))), \
                    patch.object(debian_builder.os, 'fsync', side_effect=OSError(errno.ENOSPC, 'No space left on device')):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    debian_builder.ensure_debian_base_tar(sdir6, mirror='ustc')
            self.assertEqual(ctx.exception.code, 'debian_disk_write_failed')
            self.assertEqual(len(calls), 1)
            self.assertEqual(list(artifacts.cache_dir(sdir6).glob('*.part')), [])

            # 7. Both candidates fail -> aggregated debian_download_failed
            sdir7 = self.root / 'fb-allfail'
            sdir7.mkdir(mode=0o700)
            with patch.object(artifacts, 'pinned_urlopen', side_effect=lambda art, **_kw: (_ for _ in ()).throw(urllib.error.HTTPError(art.url, 404, 'Not Found', {}, None))):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    debian_builder.ensure_debian_base_tar(sdir7, mirror='ustc')
            self.assertEqual(ctx.exception.code, 'debian_download_failed')
            self.assertIn('ustc:http_404', str(ctx.exception))
            self.assertIn('official:http_404', str(ctx.exception))

    def test_pinned_redirect_handler_enforces_mirror_cloud_hosts(self):
        import urllib.request
        for key, spec in artifacts.DEBIAN_MIRRORS.items():
            if spec.cloud_host is None:
                continue
            handler = artifacts._PinnedHTTPSRedirectHandler((spec.cloud_host,))
            req = urllib.request.Request(f'https://{spec.cloud_host}/a')
            # Same-host HTTPS redirect allowed
            same = handler.redirect_request(req, None, 302, 'Found', {}, f'https://{spec.cloud_host}/b')
            self.assertEqual(same.full_url, f'https://{spec.cloud_host}/b')
            # Cross-host HTTPS redirect rejected
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                handler.redirect_request(req, None, 302, 'Found', {}, 'https://evil.example/b')
            self.assertEqual(ctx.exception.code, 'disallowed_redirect')

    def test_builder_script_mirror_priority_direct_restore_bash_syntax_and_self_check(self):
        official_default = debian_builder._build_builder_script(proxy_port=7897)
        official = debian_builder._build_builder_script(proxy_port=7897, mirror='official', mirror_direct=False)
        self.assertEqual(official_default, official)
        self.assertNotIn('/root/.gold-apt-mirrors.orig', official)
        self.assertNotIn('79gold-mirror-direct', official)
        self.assertNotIn('priority:1', official)
        self.assertIn('Acquire::Retries "5";', official)
        for k, spec in artifacts.DEBIAN_MIRRORS.items():
            if k != 'official':
                self.assertNotIn(spec.apt_host, official)

        # Every mirror x mirror_direct combination must pass real bash -n syntax check
        for key, spec in artifacts.DEBIAN_MIRRORS.items():
            for direct in (False, True):
                script = debian_builder._build_builder_script(proxy_port=7897, mirror=key, mirror_direct=direct)
                check = subprocess.run(['/bin/bash', '-n'], input=script, text=True, capture_output=True, timeout=10)
                self.assertEqual(check.returncode, 0, f'bash -n failed for {key} direct={direct}: {check.stderr}')
                if key != 'official':
                    self.assertIn(f"https://{spec.apt_host}/debian\\tpriority:1\\nhttps://deb.debian.org/debian\\tpriority:2", script)
                    self.assertIn(f"https://{spec.apt_host}/debian-security\\tpriority:1\\nhttps://deb.debian.org/debian-security\\tpriority:2", script)
                    if direct:
                        self.assertIn(f'getent ahostsv4 {spec.apt_host}', script)
                        self.assertIn(f'Acquire::https::Proxy::{spec.apt_host} "DIRECT";', script)
                    else:
                        self.assertNotIn('Acquire::https::Proxy::', script)

        ustc_direct = debian_builder._build_builder_script(proxy_port=7897, mirror='ustc', mirror_direct=True)
        self.assertIn('/root/.gold-apt-mirrors.orig', ustc_direct)
        self.assertIn('export no_proxy="127.0.0.1,localhost"', ustc_direct)
        self.assertIn('dpkg --configure -a || true', ustc_direct)
        self.assertIn('cmp -s "/root/.gold-apt-mirrors.orig/$_f" "/etc/apt/mirrors/$_f"', ustc_direct)
        self.assertLess(ustc_direct.rindex('restore_official_mirrors'), ustc_direct.index('apt-get clean'))
        self.assertLess(ustc_direct.rindex('restore_official_mirrors'), ustc_direct.index('rm -rf /home/golduser/.cache /tmp/*'))
        self.assertLess(ustc_direct.index('ERROR: apt mirror residue detected'), ustc_direct.index('BUILD_OK'))
        self.assertIn('URIs: https://downloads.claude.ai/claude-desktop/apt/stable', ustc_direct)
        self.assertIn('https://claude.ai/install.sh', ustc_direct)

        # Real bash execution proof of residue self-check under set -euo pipefail (O20261205-08 P1-1)
        all_re = '|'.join(spec.apt_host.replace('.', r'\.') for k, spec in artifacts.DEBIAN_MIRRORS.items() if k != 'official')
        apt_dir = self.root / 'fake-apt'
        (apt_dir / 'mirrors').mkdir(parents=True)
        (apt_dir / 'apt.conf.d').mkdir(parents=True)
        check_cmd = (
            f"set -euo pipefail; MIRROR_ACTIVE=1; "
            f"if [ -e '{apt_dir}/apt.conf.d/79gold-mirror-direct' ] || grep -rqE '{all_re}' '{apt_dir}' "
            f"|| ( [ \"$MIRROR_ACTIVE\" -eq 1 ] && ( ! grep -q 'deb.debian.org' '{apt_dir}/mirrors/debian.list' "
            f"|| ! grep -q 'deb.debian.org' '{apt_dir}/mirrors/debian-security.list' ) ); then exit 1; fi"
        )
        # Clean state -> exit 0
        (apt_dir / 'mirrors' / 'debian.list').write_text('https://deb.debian.org/debian\n', encoding='utf-8')
        (apt_dir / 'mirrors' / 'debian-security.list').write_text('https://deb.debian.org/debian-security\n', encoding='utf-8')
        self.assertEqual(subprocess.run(['/bin/bash', '-c', check_cmd], capture_output=True).returncode, 0)
        # Mirror residue in debian.list -> exit 1
        (apt_dir / 'mirrors' / 'debian.list').write_text('https://mirrors.ustc.edu.cn/debian\n', encoding='utf-8')
        self.assertNotEqual(subprocess.run(['/bin/bash', '-c', check_cmd], capture_output=True).returncode, 0)
        # Missing deb.debian.org in debian-security.list -> exit 1
        (apt_dir / 'mirrors' / 'debian.list').write_text('https://deb.debian.org/debian\n', encoding='utf-8')
        (apt_dir / 'mirrors' / 'debian-security.list').write_text('https://other.example/sec\n', encoding='utf-8')
        self.assertNotEqual(subprocess.run(['/bin/bash', '-c', check_cmd], capture_output=True).returncode, 0)
        # Leftover 79gold-mirror-direct file -> exit 1
        (apt_dir / 'mirrors' / 'debian-security.list').write_text('https://deb.debian.org/debian-security\n', encoding='utf-8')
        (apt_dir / 'apt.conf.d' / '79gold-mirror-direct').write_text('DIRECT\n', encoding='utf-8')
        self.assertNotEqual(subprocess.run(['/bin/bash', '-c', check_cmd], capture_output=True).returncode, 0)

    def test_ensure_debian_gvproxy_stream_copy_behavior_and_no_fcopyfile(self):
        src_text = (ROOT / 'debian_artifacts.py').read_text(encoding='utf-8')
        fn_start = src_text.index('def ensure_debian_gvproxy(')
        fn_end = src_text.index('def ensure_mihomo_linux(')
        fn_body = src_text[fn_start:fn_end]
        self.assertIn('shutil.copyfileobj(', fn_body)
        for forbidden in ('shutil.copyfile(', 'shutil.copy(', 'shutil.copy2('):
            self.assertNotIn(forbidden, fn_body)

        # Behavioral test on darwin: forbid copyfile/copy/copy2, assert fsync + propagate + byte equality
        src_bin = self.root / 'src-gvproxy'
        src_bin.write_bytes(b'GVPROXY-BINARY-BYTES-12345')
        propagated = []
        with patch.object(artifacts.sys, 'platform', 'darwin'), \
                patch.object(artifacts, 'locate_gvproxy', return_value=src_bin), \
                patch.object(artifacts.shutil, 'copyfile', side_effect=AssertionError('must not use copyfile')), \
                patch.object(artifacts.shutil, 'copy2', side_effect=AssertionError('must not use copy2')), \
                patch.object(artifacts.shutil, 'copy', side_effect=AssertionError('must not use copy')), \
                patch.object(artifacts.quarantine_policy, 'read', return_value=b'0083;1;GoldVMManager;uuid'), \
                patch.object(artifacts.quarantine_policy, 'propagate', side_effect=lambda s, t: propagated.append((s, t))), \
                patch.object(artifacts.host_tools, 'verify_gvproxy'), \
                patch.object(artifacts.os, 'fsync', wraps=os.fsync) as mock_fsync:
            out = artifacts.ensure_debian_gvproxy(self.state_dir / 'gv-behav', allow_download=False)
        self.assertEqual(out.read_bytes(), b'GVPROXY-BINARY-BYTES-12345')
        self.assertEqual(len(propagated), 1)
        self.assertEqual(propagated[0][0], src_bin)
        self.assertNotEqual(propagated[0][1], src_bin)
        self.assertGreaterEqual(mock_fsync.call_count, 1)


class DebianLauncherFixesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='gold-w1-launcher-')).resolve(strict=True)
        self.root.chmod(0o700)
        self.addCleanup(lambda: shutil.rmtree(self.root, ignore_errors=True))
        self.state_dir = self.root / 'state'
        self.state_dir.mkdir(mode=0o700)

    def test_run_lock_backoff_retries_and_succeeds_after_brief_contention(self):
        lock_path = self.root / 'run.lock'
        holder = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def release_soon():
            time.sleep(0.15)
            os.close(holder)

        t = threading.Thread(target=release_soon, daemon=True)
        t.start()
        acquired = debian_launcher._acquire_run_lock(lock_path, max_attempts=10, retry_delay=0.05)
        t.join(timeout=2)
        self.assertIsNotNone(acquired)
        os.close(acquired)  # type: ignore[arg-type]

        # When held throughout all attempts, returns None
        holder2 = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(holder2, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            self.assertIsNone(debian_launcher._acquire_run_lock(lock_path, max_attempts=3, retry_delay=0.01))
        finally:
            os.close(holder2)

    def test_acpi_shutdown_tracker_initial_and_five_retries_every_20s(self):
        tracker = debian_launcher._AcpiShutdownTracker(interval=20.0, max_retries=5)
        # Before vm_ready -> never fires
        self.assertFalse(tracker.step(graceful_requested=True, vm_ready=False, child_alive=True, now=100.0))
        # First send once vm_ready
        self.assertTrue(tracker.step(graceful_requested=True, vm_ready=True, child_alive=True, now=100.0))
        # Before 20s elapsed -> does not resend
        self.assertFalse(tracker.step(graceful_requested=True, vm_ready=True, child_alive=True, now=119.9))
        # Resends exactly 5 times at +20, +40, +60, +80, +100
        for retry_idx in range(1, 6):
            t = 100.0 + retry_idx * 20.0
            self.assertTrue(
                tracker.step(graceful_requested=True, vm_ready=True, child_alive=True, now=t),
                f'expected retry #{retry_idx} at t={t}',
            )
            self.assertEqual(tracker.retry_count, retry_idx)
        # 6th retry must NOT fire
        self.assertFalse(tracker.step(graceful_requested=True, vm_ready=True, child_alive=True, now=300.0))
        self.assertEqual(tracker.retry_count, 5)

    def test_offline_timezone_clock_tigervnc_blacklist_ime_cap_and_mihomo_marker(self):
        # _detect_host_timezone with symlink
        tz_target = self.root / 'zoneinfo' / 'Asia' / 'Shanghai'
        tz_target.parent.mkdir(parents=True)
        tz_target.write_bytes(b'TZif2')
        lt = self.root / 'localtime'
        os.symlink(str(tz_target), str(lt))
        self.assertEqual(debian_launcher._detect_host_timezone(lt), 'Asia/Shanghai')

        offline_script = debian_launcher._build_guest_boot_script(
            network_mode='offline',
            share_mounts=[],
            host_timezone='Asia/Shanghai',
            host_utc_epoch=1764900000,
        )
        self.assertIn("date -u -s '@1764900000'", offline_script)
        self.assertIn('timedatectl set-timezone Asia/Shanghai', offline_script)
        self.assertIn('-BlacklistThreshold=0', offline_script)
        self.assertIn('ime_wait', offline_script)
        self.assertIn('-lt 300', offline_script)

        prot_script = debian_launcher._build_guest_boot_script(
            network_mode='protected',
            share_mounts=[],
        )
        self.assertIn('GOLD_MIHOMO_FAILED:', prot_script)
        self.assertIn('-BlacklistThreshold=0', prot_script)
        self.assertIn('-lt 300', prot_script)

        # Serial log Mihomo failure incremental scanner
        slog = self.root / 'serial.log'
        slog.write_text('boot line 1\n', encoding='utf-8')
        off, err = debian_launcher._scan_serial_for_mihomo_failure(slog, 0)
        self.assertIsNone(err)
        self.assertGreater(off, 0)
        with slog.open('a', encoding='utf-8') as f:
            f.write('GOLD_MIHOMO_FAILED: mihomo exited immediately\n')
        off2, err2 = debian_launcher._scan_serial_for_mihomo_failure(slog, off)
        self.assertGreater(off2, off)
        self.assertEqual(err2, 'mihomo exited immediately')

    def test_stale_run_dirs_cleanup_skips_locked(self):
        vm_id = 'a1b2c3d4' + '0' * 24
        tmp_root = artifacts.tmp_root(self.state_dir)
        stale = tmp_root / 'run-a1b2c3d4-stale'
        stale.mkdir(mode=0o700)
        other_vm = tmp_root / 'run-deadbeef-other'
        other_vm.mkdir(mode=0o700)
        locked = tmp_root / 'run-a1b2c3d4-locked'
        locked.mkdir(mode=0o700)
        lfd = os.open(str(locked / '.run.lock'), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            removed = debian_launcher._cleanup_stale_run_dirs(tmp_root, vm_id)
            self.assertEqual(removed, 1)
            self.assertFalse(stale.exists())
            self.assertTrue(locked.exists())
            self.assertTrue(other_vm.exists())
        finally:
            os.close(lfd)

    def test_check_gvproxy_vnc_listener_owned_vs_in_use_by_other(self):
        with patch.object(debian_launcher.subprocess, 'run') as run_mock:
            run_mock.return_value = type('R', (), {'returncode': 0, 'stdout': 'p1234\nn127.0.0.1:5910\n'})()
            self.assertEqual(debian_launcher._check_gvproxy_vnc_listener(1234, 5910), 'owned')

        with patch.object(debian_launcher.subprocess, 'run') as run_mock:
            run_mock.side_effect = [
                type('R', (), {'returncode': 1, 'stdout': ''})(),
                type('R', (), {'returncode': 0, 'stdout': 'p9999\n'})(),
            ]
            self.assertEqual(debian_launcher._check_gvproxy_vnc_listener(1234, 5910), 'in_use_by_other')

    def test_run_vm_secret_cleanup_only_after_vnc_ready_and_port_in_use_error(self):
        vm_id = '11223344' + 'a' * 24
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        for d in (artifacts.debian_root(self.state_dir), dreg.vms_root(self.state_dir), vdir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)
        managed_registry.write_private(vdir / 'config.json', {
            'vm_id': vm_id, 'name': 'test-vm', 'engine': 'debian-vz', 'os': 'debian-13-arm64',
            'cpus': 2, 'memory_gib': 4, 'disk_gib': 16.0, 'mac': '52:54:00:11:22:33',
            'vnc_port': 5915, 'vpn_configured': True, 'created_at': '2026-12-01T00:00:00+00:00',
        })
        managed_registry.write_private(vdir / 'vnc-secret.json', {'version': 1, 'password': 'secret88'})
        managed_registry.write_private(vdir / 'shares.json', {'version': 1, 'shares': []})
        managed_registry.write_private(vdir / 'vpn-bundle.json', {
            'version': 1,
            'mihomo_config': {'mixed-port': 7890, 'rules': ['MATCH,PROXY']},
            'endpoints': [['tcp', '8.8.8.8', 443]],
            'summary': {'count': 1},
            'digest': '0' * 64,
        })
        fake_mihomo = self.root / 'mihomo'
        fake_mihomo.write_bytes(b'ELF')
        fake_mihomo.chmod(0o700)
        fake_helper = self.root / 'GoldDebianVM'
        fake_helper.write_bytes(b'BIN')
        fake_helper.chmod(0o700)
        fake_gv = self.root / 'gvproxy'
        fake_gv.write_bytes(b'GV')
        fake_gv.chmod(0o700)

        observed = {'secrets_at_ready': None, 'secrets_after_vnc': None, 'gv_argv': None, 'signals': []}

        class _FakeBackend:
            pid = 4242
            returncode = None
            def poll(self):
                return self.returncode
            def send_signal(self, _s):
                self.returncode = 0
            def wait(self, timeout=None):
                self.returncode = 0
                return 0
            def kill(self):
                self.returncode = -9

        class _FakeChild:
            pid = 4343
            def __init__(self, ready_path: Path, run_dir: Path):
                self.ready_path = ready_path
                self.run_dir = run_dir
                self.polls = 0
                self.returncode = None
            def poll(self):
                self.polls += 1
                if self.polls == 2 and not self.ready_path.exists():
                    self.ready_path.write_text('READY\n', encoding='utf-8')
                if self.polls == 4 and observed['secrets_at_ready'] is None:
                    observed['secrets_at_ready'] = (
                        (self.run_dir / 'vnc-stage' / 'vnc-pass').exists(),
                        (self.run_dir / 'vpn-stage' / 'config.yaml').exists(),
                    )
                if self.returncode is not None:
                    return self.returncode
                if observed['secrets_after_vnc'] is not None:
                    self.returncode = 0
                return self.returncode
            def send_signal(self, sig):
                observed['signals'].append(sig)
                if sig == signal.SIGUSR2:
                    self.returncode = 0
            def wait(self, timeout=None):
                self.returncode = 0
                return 0
            def kill(self):
                self.returncode = -9

        class _DummySock:
            def __init__(self):
                self._rfd, self._wfd = os.pipe()
            def bind(self, _p):
                pass
            def connect(self, _p):
                pass
            def setsockopt(self, *a):
                pass
            def send(self, b):
                return len(b)
            def setblocking(self, flag):
                os.set_blocking(self._rfd, flag)
            def fileno(self):
                return self._rfd
            def recvmsg(self, n):
                raise BlockingIOError()
            def close(self):
                for fd in (self._rfd, self._wfd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        state = {'child': None, 'run_dir': None}

        def fake_popen(cmd, **kwargs):
            if str(fake_gv) in cmd[0]:
                observed['gv_argv'] = list(cmd)
                # Create gv.sock so launcher proceeds
                for a in cmd:
                    if isinstance(a, str) and a.startswith('unixgram://'):
                        Path(a.removeprefix('unixgram://')).write_bytes(b'')
                return _FakeBackend()
            ready_idx = cmd.index('--ready-file') + 1
            ready_path = Path(cmd[ready_idx])
            state['run_dir'] = ready_path.parent
            state['child'] = _FakeChild(ready_path, ready_path.parent)
            return state['child']

        probe_gate = {'allow': False}
        def fake_probe(_port, timeout=0.8):
            if observed['secrets_at_ready'] is not None:
                probe_gate['allow'] = True
            return 'RFB 003.008' if probe_gate['allow'] else None

        orig_cleanup = debian_launcher._cleanup_stage_secrets
        def spy_cleanup(paths):
            res = orig_cleanup(paths)
            if state['run_dir'] is not None and observed['secrets_after_vnc'] is None and observed['secrets_at_ready'] is not None:
                observed['secrets_after_vnc'] = (
                    (state['run_dir'] / 'vnc-stage' / 'vnc-pass').exists(),
                    (state['run_dir'] / 'vpn-stage' / 'config.yaml').exists(),
                )
            return res

        with patch.object(artifacts, 'ensure_helper_binary', return_value=fake_helper), \
                patch.object(artifacts, 'ensure_debian_gvproxy', return_value=fake_gv), \
                patch.object(artifacts, 'ensure_mihomo_linux', return_value=fake_mihomo), \
                patch.object(artifacts, 'short_socket_dir', side_effect=lambda p='gl-': Path(tempfile.mkdtemp(prefix=p, dir=str(self.root)))), \
                patch.object(debian_launcher, 'build_seed_iso', side_effect=lambda iso, **kw: iso.write_bytes(b'ISO')), \
                patch.object(debian_launcher.subprocess, 'Popen', side_effect=fake_popen), \
                patch.object(debian_launcher.socket, 'socket', side_effect=lambda *a, **kw: _DummySock()), \
                patch.object(debian_launcher, '_probe_rfb', side_effect=fake_probe), \
                patch.object(debian_launcher, '_check_gvproxy_vnc_listener', return_value='owned'), \
                patch.object(debian_launcher, '_cleanup_stage_secrets', side_effect=spy_cleanup):
            rc = debian_launcher.run_vm(
                state_dir=self.state_dir,
                source_dir=ROOT,
                vm_id=vm_id,
                network_mode='protected',
            )

        self.assertEqual(rc, 0)
        # Secrets MUST still exist after vm.ready (before vnc_ready)
        self.assertEqual(observed['secrets_at_ready'], (True, True))
        # Secrets MUST be deleted immediately once vnc_ready becomes True
        self.assertEqual(observed['secrets_after_vnc'], (False, False))
        # L-12: --services must NOT be passed to gvproxy
        self.assertIsNotNone(observed['gv_argv'])
        self.assertNotIn('--services', observed['gv_argv'])
        # M-13: status.json must record gvproxy_config
        final_status = managed_registry.read_private(vdir / 'status.json')
        self.assertTrue(str(final_status.get('gvproxy_config', '')).endswith('gv.yaml'))
        self.assertTrue(final_status.get('vnc_ready'))

        # NEW-L-4: port occupied by another process must fail closed with error_type='vnc_port_in_use'
        observed['secrets_after_vnc'] = None
        with patch.object(artifacts, 'ensure_helper_binary', return_value=fake_helper), \
                patch.object(artifacts, 'ensure_debian_gvproxy', return_value=fake_gv), \
                patch.object(artifacts, 'ensure_mihomo_linux', return_value=fake_mihomo), \
                patch.object(artifacts, 'short_socket_dir', side_effect=lambda p='gl-': Path(tempfile.mkdtemp(prefix=p, dir=str(self.root)))), \
                patch.object(debian_launcher, 'build_seed_iso', side_effect=lambda iso, **kw: iso.write_bytes(b'ISO')), \
                patch.object(debian_launcher.subprocess, 'Popen', side_effect=fake_popen), \
                patch.object(debian_launcher.socket, 'socket', side_effect=lambda *a, **kw: _DummySock()), \
                patch.object(debian_launcher, '_probe_rfb', return_value='RFB 003.008'), \
                patch.object(debian_launcher, '_check_gvproxy_vnc_listener', return_value='in_use_by_other'):
            rc2 = debian_launcher.run_vm(
                state_dir=self.state_dir,
                source_dir=ROOT,
                vm_id=vm_id,
                network_mode='protected',
            )
        self.assertEqual(rc2, 1)
        err_status = managed_registry.read_private(vdir / 'status.json')
        self.assertEqual(err_status.get('state'), 'failed-closed')
        self.assertEqual(err_status.get('error_type'), 'vnc_port_in_use')
        self.assertFalse(err_status.get('vnc_ready'))

    def test_backend_exit_triggers_graceful_acpi_not_hard_kill(self):
        vm_id = '55667788' + 'b' * 24
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        for d in (artifacts.debian_root(self.state_dir), dreg.vms_root(self.state_dir), vdir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)
        managed_registry.write_private(vdir / 'config.json', {
            'vm_id': vm_id, 'name': 'test-vm-2', 'engine': 'debian-vz', 'os': 'debian-13-arm64',
            'cpus': 2, 'memory_gib': 4, 'disk_gib': 16.0, 'mac': '52:54:00:44:55:66',
            'vnc_port': 5916, 'vpn_configured': False, 'created_at': '2026-12-01T00:00:00+00:00',
        })
        managed_registry.write_private(vdir / 'vnc-secret.json', {'version': 1, 'password': 'secret99'})
        managed_registry.write_private(vdir / 'shares.json', {'version': 1, 'shares': []})
        fake_helper = self.root / 'GoldDebianVM2'
        fake_helper.write_bytes(b'BIN')
        fake_helper.chmod(0o700)
        fake_gv = self.root / 'gvproxy2'
        fake_gv.write_bytes(b'GV')
        fake_gv.chmod(0o700)

        signals_received: list[int] = []

        class _DyingBackend:
            pid = 5151
            def __init__(self):
                self.polls = 0
                self.returncode = None
            def poll(self):
                self.polls += 1
                if self.polls >= 3:
                    self.returncode = 2
                return self.returncode
            def send_signal(self, _s):
                self.returncode = 2
            def wait(self, timeout=None):
                return self.returncode or 0
            def kill(self):
                self.returncode = -9

        class _AcpiChild:
            pid = 5252
            def __init__(self, ready_path: Path):
                self.ready_path = ready_path
                self.returncode = None
                self.polls = 0
            def poll(self):
                self.polls += 1
                if self.polls == 1 and not self.ready_path.exists():
                    self.ready_path.write_text('READY\n', encoding='utf-8')
                return self.returncode
            def send_signal(self, sig):
                signals_received.append(sig)
                if sig == signal.SIGUSR2:
                    self.returncode = 0
            def wait(self, timeout=None):
                self.returncode = 0
                return 0
            def kill(self):
                self.returncode = -9

        class _DummySock:
            def __init__(self):
                self._rfd, self._wfd = os.pipe()
            def bind(self, _p): pass
            def connect(self, _p): pass
            def setsockopt(self, *a): pass
            def send(self, b): return len(b)
            def setblocking(self, flag): os.set_blocking(self._rfd, flag)
            def fileno(self): return self._rfd
            def recvmsg(self, n): raise BlockingIOError()
            def close(self):
                for fd in (self._rfd, self._wfd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        def fake_popen(cmd, **kwargs):
            if str(fake_gv) in cmd[0]:
                for a in cmd:
                    if isinstance(a, str) and a.startswith('unixgram://'):
                        Path(a.removeprefix('unixgram://')).write_bytes(b'')
                return _DyingBackend()
            ready_path = Path(cmd[cmd.index('--ready-file') + 1])
            return _AcpiChild(ready_path)

        with patch.object(artifacts, 'ensure_helper_binary', return_value=fake_helper), \
                patch.object(artifacts, 'ensure_debian_gvproxy', return_value=fake_gv), \
                patch.object(artifacts, 'short_socket_dir', side_effect=lambda p='gl-': Path(tempfile.mkdtemp(prefix=p, dir=str(self.root)))), \
                patch.object(debian_launcher, 'build_seed_iso', side_effect=lambda iso, **kw: iso.write_bytes(b'ISO')), \
                patch.object(debian_launcher.subprocess, 'Popen', side_effect=fake_popen), \
                patch.object(debian_launcher.socket, 'socket', side_effect=lambda *a, **kw: _DummySock()), \
                patch.object(debian_launcher, '_probe_rfb', return_value=None), \
                patch.object(debian_launcher, '_check_gvproxy_vnc_listener', return_value='not_listening'):
            rc = debian_launcher.run_vm(
                state_dir=self.state_dir,
                source_dir=ROOT,
                vm_id=vm_id,
                network_mode='offline',
            )

        self.assertEqual(rc, 1)
        # Child MUST receive SIGUSR2 (graceful ACPI), NOT SIGTERM (hard kill)
        self.assertEqual(signals_received, [signal.SIGUSR2])
        st = managed_registry.read_private(vdir / 'status.json')
        self.assertEqual(st.get('state'), 'failed-closed')
        self.assertEqual(st.get('error_type'), 'gvproxy_exit_2')

    def test_launcher_source_guards_early_signals_and_no_services(self):
        src = (ROOT / 'debian_launcher.py').read_text(encoding='utf-8')
        self.assertNotIn('--services', src)
        # NEW-L-3: signal.signal registered BEFORE artifacts.ensure_helper_binary(...)
        self.assertLess(src.index('signal.signal(signal.SIGTERM'), src.index('artifacts.ensure_helper_binary('))


class GoldDebianVMSwiftSerialDrainTests(unittest.TestCase):
    def test_swift_serial_uses_bounded_8mib_pipe_with_continuous_drain(self):
        swift_src = (ROOT / 'GoldDebianVM.swift').read_text(encoding='utf-8')
        # M-14: serial output routed through Pipe, capped at 8 MiB, O_NOFOLLOW + 0o600
        self.assertIn('8 * 1024 * 1024', swift_src)
        self.assertIn('outPipe.fileHandleForWriting', swift_src)
        self.assertIn('outPipe.fileHandleForReading', swift_src)
        self.assertIn('O_NOFOLLOW', swift_src)
        self.assertIn('0o600', swift_src)
        self.assertIn('Darwin.read(pipeReadFD', swift_src)
        # Ensure capReached skips writes while keeping the read loop alive (never breaks on capReached)
        loop_match = re.search(r'while true \{.*?\n            \}', swift_src, re.DOTALL)
        self.assertIsNotNone(loop_match)
        loop_body = loop_match.group(0)
        self.assertIn('if !capReached', loop_body)
        # Only break on EOF (n == 0) or non-EINTR read error, never on capReached
        self.assertNotRegex(loop_body, r'capReached\s*=\s*true[\s\S]{0,120}\bbreak\b')


if __name__ == '__main__':
    unittest.main()
