"""Packet normalization and traffic statistics for the monitoring engine."""

from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import ipaddress
import math
import time
from typing import Deque, Iterable

from scapy.all import ARP, IP, IPv6, TCP, UDP
from scapy.packet import Packet

from nids.config import DetectionConfig
from nids.detection_rules import DetectionEngine
from nids.models import PacketDetails, SecurityAlert, TrafficWindowStats


class TrafficAnalyzer:
    """Accumulate traffic statistics and pass normalized packets to the rules."""

    def __init__(
        self,
        window_seconds: float = 10.0,
        port_threshold: int = 10,
        local_ips: Iterable[str] = (),
        *,
        detection_config: DetectionConfig | None = None,
    ) -> None:
        if detection_config is None:
            detection_config = DetectionConfig(
                window_seconds=window_seconds, port_scan_threshold=port_threshold
            )
        self.window_seconds = detection_config.window_seconds
        self.port_threshold = detection_config.port_scan_threshold
        self.local_ips = {
            str(ipaddress.ip_address(address))
            for address in (detection_config.local_ips or tuple(local_ips))
        }
        self.source_packet_counts: Counter[str] = Counter()
        self.destination_packet_counts: Counter[str] = Counter()
        self.protocol_counts: Counter[str] = Counter(
            {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0}
        )
        self.direction_counts: Counter[str] = Counter(
            {"incoming": 0, "outgoing": 0, "internal": 0, "external": 0, "unknown": 0}
        )
        self.destination_port_counts: Counter[int] = Counter()
        self.destination_ports_by_source: dict[str, set[int]] = defaultdict(set)
        self.unique_destination_ports_by_endpoint: dict[
            tuple[str, str], set[int]
        ] = defaultdict(set)
        self.tcp_syn_packet_counts: Counter[tuple[str, str]] = Counter()
        self.tcp_syn_ack_packet_counts: Counter[tuple[str, str]] = Counter()
        self.tcp_established_connection_counts: Counter[tuple[str, str]] = Counter()
        self.alerts: list[SecurityAlert] = []
        self._pending_handshakes: dict[
            tuple[str, int, str, int], tuple[bool, float]
        ] = {}
        self._new_alerts: Deque[SecurityAlert] = deque()
        self._recent_packets: Deque[tuple[float, str]] = deque()
        self._recent_source_counts: Counter[str] = Counter()
        self.detection_engine = DetectionEngine(detection_config)
        self.port_scan_detector = self.detection_engine.port_scan_detector

    def process_packet(self, packet: Packet, timestamp: float | None = None) -> bool:
        """Record a supported packet; return False for an unrecognized packet."""
        details = self._packet_details(packet)
        if details is None:
            return False

        packet_time = (
            float(timestamp)
            if timestamp is not None
            else float(getattr(packet, "time", time.time()))
        )
        if not math.isfinite(packet_time):
            raise ValueError("timestamp must be finite")

        self.source_packet_counts[details.source] += 1
        self.destination_packet_counts[details.destination] += 1
        self.direction_counts[details.direction] += 1
        if details.protocol is not None:
            self.protocol_counts[details.protocol] += 1
        if details.destination_port is not None:
            self.destination_port_counts[details.destination_port] += 1
            self.destination_ports_by_source[details.source].add(
                details.destination_port
            )
            self.unique_destination_ports_by_endpoint[
                (details.source, details.destination)
            ].add(details.destination_port)

        self._track_tcp_handshake(details, packet_time)
        self._queue_alerts(self.detection_engine.process_packet(details, packet_time))

        self._recent_packets.append((packet_time, details.source))
        self._recent_source_counts[details.source] += 1
        self._discard_expired_packets(packet_time)
        return True

    def flush_detections(self, timestamp: float | None = None) -> list[SecurityAlert]:
        """Evaluate elapsed handshake timeouts without needing another packet."""
        current_time = time.time() if timestamp is None else float(timestamp)
        if not math.isfinite(current_time):
            raise ValueError("timestamp must be finite")
        alerts = self.detection_engine.flush(current_time)
        self._queue_alerts(alerts)
        return alerts

    def drain_alerts(self) -> list[SecurityAlert]:
        """Return alerts not yet consumed by the capture coordinator."""
        new_alerts = list(self._new_alerts)
        self._new_alerts.clear()
        return new_alerts

    def get_window_stats(self, now: float | None = None) -> TrafficWindowStats:
        """Return recent packet counts and rates for the configured window."""
        current_time = time.time() if now is None else float(now)
        if not math.isfinite(current_time):
            raise ValueError("now must be finite")
        self._discard_expired_packets(current_time)
        source_counts = dict(self._recent_source_counts)
        packet_count = len(self._recent_packets)
        return TrafficWindowStats(
            packet_count=packet_count,
            packets_per_second=packet_count / self.window_seconds,
            packets_by_source=source_counts,
            packets_per_second_by_source={
                source: count / self.window_seconds
                for source, count in source_counts.items()
            },
        )

    def get_port_scan_candidates(self) -> dict[str, int]:
        """Return sources reaching the legacy distinct-port candidate threshold."""
        return {
            source: len(ports)
            for source, ports in self.destination_ports_by_source.items()
            if len(ports) >= self.port_threshold
        }

    def snapshot(self, now: float | None = None) -> dict[str, object]:
        """Build a JSON-serializable monitoring-history snapshot."""
        window_stats = self.get_window_stats(now)
        return {
            "packet_count": sum(self.source_packet_counts.values()),
            "packets_per_second": window_stats.packets_per_second,
            "packets_by_source": dict(self.source_packet_counts),
            "destination_packet_counts": dict(self.destination_packet_counts),
            "protocol_counts": dict(self.protocol_counts),
            "direction_counts": dict(self.direction_counts),
            "destination_port_counts": {
                str(port): count for port, count in self.destination_port_counts.items()
            },
        }

    def _queue_alerts(self, alerts: Iterable[SecurityAlert]) -> None:
        self.alerts.extend(alerts)
        self._new_alerts.extend(alerts)

    def _track_tcp_handshake(self, details: PacketDetails, timestamp: float) -> None:
        if details.protocol != "TCP" or details.source_port is None:
            return
        self._expire_handshakes(timestamp)
        flags = details.tcp_flags
        is_syn = bool(flags & 0x02)
        is_ack = bool(flags & 0x10)
        connection = (
            details.source,
            details.source_port,
            details.destination,
            details.destination_port or 0,
        )
        if is_syn and not is_ack:
            self.tcp_syn_packet_counts[(details.source, details.destination)] += 1
            self._pending_handshakes[connection] = (False, timestamp)
        elif is_syn and is_ack:
            self.tcp_syn_ack_packet_counts[(details.source, details.destination)] += 1
            reverse_connection = (
                details.destination,
                details.destination_port or 0,
                details.source,
                details.source_port,
            )
            if reverse_connection in self._pending_handshakes:
                self._pending_handshakes[reverse_connection] = (True, timestamp)
        elif is_ack and connection in self._pending_handshakes:
            saw_syn_ack, _ = self._pending_handshakes[connection]
            if saw_syn_ack:
                self.tcp_established_connection_counts[
                    (details.source, details.destination)
                ] += 1
                del self._pending_handshakes[connection]

    def _expire_handshakes(self, now: float) -> None:
        cutoff = now - self.window_seconds
        expired = [
            key
            for key, (_, last_seen) in self._pending_handshakes.items()
            if last_seen <= cutoff
        ]
        for key in expired:
            del self._pending_handshakes[key]

    def _packet_details(self, packet: Packet) -> PacketDetails | None:
        if packet.haslayer(IP):
            network_packet = packet[IP]
            source = network_packet.src
            destination = network_packet.dst
            is_icmp = network_packet.proto == 1
        elif packet.haslayer(IPv6):
            network_packet = packet[IPv6]
            source = network_packet.src
            destination = network_packet.dst
            is_icmp = network_packet.nh == 58
        elif packet.haslayer(ARP):
            arp_packet = packet[ARP]
            source = arp_packet.psrc
            destination = arp_packet.pdst
            return PacketDetails(
                source=source,
                destination=destination,
                protocol="ARP",
                destination_port=None,
                source_port=None,
                direction=self._direction(source, destination),
                source_mac=str(arp_packet.hwsrc),
                arp_operation=int(arp_packet.op),
            )
        else:
            return None

        direction = self._direction(source, destination)
        if packet.haslayer(TCP):
            transport_packet = packet[TCP]
            return PacketDetails(
                source,
                destination,
                "TCP",
                int(transport_packet.dport),
                int(transport_packet.sport),
                direction,
                int(transport_packet.flags),
            )
        if packet.haslayer(UDP):
            transport_packet = packet[UDP]
            return PacketDetails(
                source,
                destination,
                "UDP",
                int(transport_packet.dport),
                int(transport_packet.sport),
                direction,
            )
        protocol = "ICMP" if is_icmp else None
        return PacketDetails(source, destination, protocol, None, None, direction)

    def _direction(self, source: str, destination: str) -> str:
        if not self.local_ips:
            return "unknown"
        source_is_local = source in self.local_ips
        destination_is_local = destination in self.local_ips
        if source_is_local and destination_is_local:
            return "internal"
        if source_is_local:
            return "outgoing"
        if destination_is_local:
            return "incoming"
        return "external"

    def _discard_expired_packets(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._recent_packets and self._recent_packets[0][0] <= cutoff:
            _, source = self._recent_packets.popleft()
            self._recent_source_counts[source] -= 1
            if self._recent_source_counts[source] == 0:
                del self._recent_source_counts[source]
