"""Debian-specific Ethernet packet policy built atop unmodified packet_policy.py.

Leaves packet_policy.py byte-for-byte untouched so macOS preinstalled environments
keep their pinned PACKET_SHA256 digest intact. Allows only:
  1. DHCP/ARP on 192.168.127.0/24
  2. Gateway-initiated loopback VNC TCP connections to the pinned guest VNC port (5901)
  3. (Protected mode only) Guest outbound flows to pinned public IPv4 VPN endpoints

Offline mode (offline=True) constructs with zero external endpoints so 100% of
external internet egress is dropped fail-closed.
"""
from __future__ import annotations

import ipaddress
import math
import threading
import time
from collections import Counter
from typing import Callable, Iterable

import packet_policy


class DebianPacketPolicy(packet_policy.PacketPolicy):
    """Stateful L2/L3/L4 filter for a single Debian 13 ARM64 VZ guest."""

    def __init__(
        self,
        guest_mac: str,
        endpoints: Iterable[tuple[str, str, int]] = (),
        *,
        vnc_port: int = 5901,
        offline: bool = False,
        guest_ip: str = '192.168.127.2',
        gateway_ip: str = '192.168.127.1',
        gateway_mac: str = '5a:94:ef:e4:0c:dd',
        max_flows: int = 512,
        max_dhcp_transactions: int = 16,
        tcp_timeout: float = 300.0,
        udp_timeout: float = 60.0,
        dhcp_timeout: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(vnc_port) is not int or not 1 <= vnc_port <= 65535 or vnc_port == 53:
            raise ValueError('vnc_port must be a valid non-DNS TCP port')
        if type(offline) is not bool:
            raise ValueError('offline must be bool')
        parsed_endpoints = frozenset(self._endpoint(item) for item in endpoints)
        if offline:
            if parsed_endpoints:
                raise ValueError('offline policy must not accept external endpoints')
        elif not parsed_endpoints:
            raise ValueError('at least one explicit proxy endpoint is required')

        self.guest_mac = packet_policy._mac(guest_mac)
        self.gateway_mac = packet_policy._mac(gateway_mac)
        self.guest_ip = ipaddress.IPv4Address(guest_ip).packed
        self.gateway_ip = ipaddress.IPv4Address(gateway_ip).packed
        if self.guest_mac == self.gateway_mac or self.guest_ip == self.gateway_ip:
            raise ValueError('guest and gateway identities must differ')
        subnet = ipaddress.IPv4Network('192.168.127.0/24')
        if any(ipaddress.IPv4Address(a) not in subnet or a[-1] in (0, 255)
               for a in (self.guest_ip, self.gateway_ip)):
            raise ValueError('guest and gateway must be usable 192.168.127.0/24 addresses')

        self._allow_management = True
        self._vnc_port = vnc_port
        self._offline = offline
        self.max_flows = packet_policy._positive_int(max_flows, 'max_flows')
        self.max_dhcp_transactions = packet_policy._positive_int(max_dhcp_transactions, 'max_dhcp_transactions')
        for value in (tcp_timeout, udp_timeout, dhcp_timeout):
            if isinstance(value, bool) or not isinstance(value, (float, int)) or not math.isfinite(value) or value <= 0:
                raise ValueError('timeouts must be finite positive numbers')
        self.tcp_timeout = float(tcp_timeout)
        self.udp_timeout = float(udp_timeout)
        self.dhcp_timeout = float(dhcp_timeout)
        self._clock = clock
        self._endpoints = parsed_endpoints
        self._flows: dict[tuple[int, int, bytes, int], packet_policy._Flow] = {}
        self._dhcp: dict[int, packet_policy._DHCP] = {}
        self._counts: Counter[str] = Counter()
        self._lock = threading.RLock()
        self._last_now = -math.inf
        self._next_gc = -math.inf

    def _data(self, p: packet_policy._Packet, outbound: bool, now: float) -> None:
        packet_policy._require(p.sport != 53 and p.dport != 53, 'dns')
        peer, peer_port, local_port = (
            (p.dst, p.dport, p.sport) if outbound else (p.src, p.sport, p.dport)
        )
        management = p.protocol == 6 and peer == self.gateway_ip and local_port == self._vnc_port
        if management:
            packet_policy._require(
                self._allow_management and 1024 <= peer_port <= 65535,
                'management_disabled_or_port',
            )
        else:
            packet_policy._require((p.protocol, peer, peer_port) in self._endpoints, 'endpoint')

        key = (p.protocol, local_port, peer, peer_port)
        flow = self._flows.get(key)
        if flow is not None and flow.expires <= now:
            del self._flows[key]
            flow = None
        initiator = (not outbound) if management else outbound
        if flow is None:
            packet_policy._require(initiator, 'unsolicited_reply')
            if p.protocol == 6:
                packet_policy._require(
                    bool(p.flags & packet_policy.SYN)
                    and not p.flags & (packet_policy.ACK | packet_policy.FIN | packet_policy.RST),
                    'tcp_new_not_syn',
                )
            self._prune(now, force=True)
            packet_policy._require(len(self._flows) < self.max_flows, 'flow_cache_full')
            timeout = self.tcp_timeout if p.protocol == 6 else self.udp_timeout
            self._flows[key] = packet_policy._Flow(
                management, now + timeout, 'syn_sent' if p.protocol == 6 else 'udp', p.seq
            )
            return
        packet_policy._require(flow.management == management, 'flow_kind')
        if p.protocol == 17:
            if initiator:
                flow.expires = now + self.udp_timeout
            return
        self._tcp(flow, p, initiator)
        if p.flags & packet_policy.RST:
            del self._flows[key]
        elif initiator:
            timeout = (
                min(self.tcp_timeout, 30.0)
                if (flow.initiator_fin or flow.responder_fin)
                else self.tcp_timeout
            )
            flow.expires = now + timeout


_BROADCAST_IPV4 = ipaddress.IPv4Address('255.255.255.255')
_CGNAT_NET = ipaddress.IPv4Network('100.64.0.0/10')


def _is_public_unicast_ipv4(raw_ip: bytes) -> bool:
    addr = ipaddress.IPv4Address(raw_ip)
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or addr == _BROADCAST_IPV4
        or addr in _CGNAT_NET
        or not addr.is_global
    ):
        return False
    return True


class DebianBuildPacketPolicy(packet_policy.PacketPolicy):
    """Fail-closed L2/L3/L4 packet filter for golden image build VMs.

    Permits only:
      1. ARP & DHCP (UDP 67/68) on 192.168.127.0/24
      2. Guest-initiated DNS (UDP/TCP 53) to gateway 192.168.127.1
      3. Guest-initiated TCP to hostIP 192.168.127.254:{proxy_port} ONLY when proxy_port is set
      4. Guest-initiated TCP/UDP to globally routable unicast public IPv4 addresses

    Explicitly denies all other hostIP traffic, RFC1918 private networks, loopback 127/8,
    link-local 169.254/16 (cloud metadata), CGNAT 100.64/10, multicast/broadcast, and all IPv6.
    """

    def __init__(
        self,
        proxy_port: int | None = None,
        *,
        guest_mac: str = '52:54:00:12:34:5e',
        guest_ip: str = '192.168.127.2',
        gateway_ip: str = '192.168.127.1',
        host_ip: str = '192.168.127.254',
        gateway_mac: str = '5a:94:ef:e4:0c:dd',
        max_flows: int = 2048,
        max_dhcp_transactions: int = 16,
        tcp_timeout: float = 300.0,
        udp_timeout: float = 60.0,
        dhcp_timeout: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if proxy_port is not None:
            if type(proxy_port) is not int or not 1024 <= proxy_port <= 65535:
                raise ValueError('proxy_port must be None or an integer in 1024..65535')

        self.guest_mac = packet_policy._mac(guest_mac)
        self.gateway_mac = packet_policy._mac(gateway_mac)
        self.guest_ip = ipaddress.IPv4Address(guest_ip).packed
        self.gateway_ip = ipaddress.IPv4Address(gateway_ip).packed
        self.host_ip = ipaddress.IPv4Address(host_ip).packed
        if self.guest_mac == self.gateway_mac or len({self.guest_ip, self.gateway_ip, self.host_ip}) != 3:
            raise ValueError('guest, gateway, and host identities must differ')
        subnet = ipaddress.IPv4Network('192.168.127.0/24')
        if any(ipaddress.IPv4Address(a) not in subnet or a[-1] in (0, 255)
               for a in (self.guest_ip, self.gateway_ip, self.host_ip)):
            raise ValueError('guest, gateway, and host must be usable 192.168.127.0/24 addresses')

        self._proxy_port = proxy_port
        self._allow_management = False
        self.max_flows = packet_policy._positive_int(max_flows, 'max_flows')
        self.max_dhcp_transactions = packet_policy._positive_int(max_dhcp_transactions, 'max_dhcp_transactions')
        for value in (tcp_timeout, udp_timeout, dhcp_timeout):
            if isinstance(value, bool) or not isinstance(value, (float, int)) or not math.isfinite(value) or value <= 0:
                raise ValueError('timeouts must be finite positive numbers')
        self.tcp_timeout = float(tcp_timeout)
        self.udp_timeout = float(udp_timeout)
        self.dhcp_timeout = float(dhcp_timeout)
        self._clock = clock
        self._endpoints = frozenset()
        self._flows: dict[tuple[int, int, bytes, int], packet_policy._Flow] = {}
        self._dhcp: dict[int, packet_policy._DHCP] = {}
        self._counts: Counter[str] = Counter()
        self._lock = threading.RLock()
        self._last_now = -math.inf
        self._next_gc = -math.inf

    def _arp(self, frame: bytes, outbound: bool, eth_dst: bytes) -> None:
        if self._proxy_port is not None:
            packet_policy._require(len(frame) >= 42, 'arp_length')
            self._padding(frame, 42)
            htype, ptype, hlen, plen, op = packet_policy.struct.unpack_from('!HHBBH', frame, 14)
            packet_policy._require((htype, ptype, hlen, plen) == (1, 0x0800, 6, 4) and op in (1, 2), 'arp_header')
            sha, spa, tha, tpa = frame[22:28], frame[28:32], frame[32:38], frame[38:42]
            packet_policy._require(sha == (self.guest_mac if outbound else self.gateway_mac), 'arp_sender_mac')
            if outbound and spa == self.guest_ip and tpa == self.host_ip:
                if op == 1:
                    known_host = (tha == self.gateway_mac and eth_dst == self.gateway_mac)
                    packet_policy._require(
                        (tha == packet_policy.ZERO_MAC and eth_dst in (packet_policy.BROADCAST_MAC, self.gateway_mac))
                        or known_host,
                        'arp_request_target',
                    )
                else:
                    packet_policy._require(
                        tha == self.gateway_mac and eth_dst == self.gateway_mac,
                        'arp_addresses',
                    )
                return
            if not outbound and spa == self.host_ip:
                if op == 1:
                    known_guest = (tpa == self.guest_ip and tha == self.guest_mac and eth_dst == self.guest_mac)
                    packet_policy._require(
                        (tha == packet_policy.ZERO_MAC and tpa == self.guest_ip) or known_guest,
                        'arp_addresses',
                    )
                else:
                    packet_policy._require(
                        tpa == self.guest_ip and tha == self.guest_mac and eth_dst == self.guest_mac,
                        'arp_addresses',
                    )
                return
        super()._arp(frame, outbound, eth_dst)

    def _data(self, p: packet_policy._Packet, outbound: bool, now: float) -> None:
        peer, peer_port, local_port = (
            (p.dst, p.dport, p.sport) if outbound else (p.src, p.sport, p.dport)
        )
        if peer == self.gateway_ip:
            packet_policy._require(peer_port == 53 and p.protocol in (6, 17), 'gateway_port')
        elif peer == self.host_ip:
            packet_policy._require(
                self._proxy_port is not None and p.protocol == 6 and peer_port == self._proxy_port,
                'host_ip',
            )
        else:
            packet_policy._require(_is_public_unicast_ipv4(peer), 'non_public_ip')

        key = (p.protocol, local_port, peer, peer_port)
        flow = self._flows.get(key)
        if flow is not None and flow.expires <= now:
            del self._flows[key]
            flow = None
        initiator = outbound
        if flow is None:
            packet_policy._require(initiator, 'unsolicited_reply')
            if p.protocol == 6:
                packet_policy._require(
                    bool(p.flags & packet_policy.SYN)
                    and not p.flags & (packet_policy.ACK | packet_policy.FIN | packet_policy.RST),
                    'tcp_new_not_syn',
                )
            self._prune(now, force=True)
            packet_policy._require(len(self._flows) < self.max_flows, 'flow_cache_full')
            timeout = self.tcp_timeout if p.protocol == 6 else self.udp_timeout
            self._flows[key] = packet_policy._Flow(
                False, now + timeout, 'syn_sent' if p.protocol == 6 else 'udp', p.seq
            )
            return
        packet_policy._require(not flow.management, 'flow_kind')
        if p.protocol == 17:
            if initiator:
                flow.expires = now + self.udp_timeout
            return
        self._tcp(flow, p, initiator)
        if p.flags & packet_policy.RST:
            del self._flows[key]
        elif initiator:
            timeout = (
                min(self.tcp_timeout, 30.0)
                if (flow.initiator_fin or flow.responder_fin)
                else self.tcp_timeout
            )
            flow.expires = now + timeout
