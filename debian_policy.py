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
