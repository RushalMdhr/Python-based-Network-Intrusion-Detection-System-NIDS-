from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import math
import time
from typing import Deque

from scapy.all import ARP, IP, IPv6, TCP, UDP
from scapy.packet import Packet


@dataclass(frozen=True)
class TrafficWindowStats:
    packet_count: int
    packets_per_second: float
    packets_by_source: dict[str, int]
    packets_per_second_by_source: dict[str, float]


class TrafficAnalyzer:
    """Accumulate packet statistics for later reporting or detection."""

    def __init__(
        self, window_seconds: float = 10.0, port_threshold: int = 10
    ) -> None:
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a finite number greater than zero")
        if port_threshold <= 0:
            raise ValueError("port_threshold must be greater than zero")

        self.window_seconds = window_seconds
        self.port_threshold = port_threshold
        self.source_packet_counts: Counter[str] = Counter()
        self.destination_packet_counts: Counter[str] = Counter()
        self.protocol_counts: Counter[str] = Counter(
            {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0}
        )
        self.destination_port_counts: Counter[int] = Counter()
        self.destination_ports_by_source: dict[str, set[int]] = defaultdict(set)
        self._recent_packets: Deque[tuple[float, str]] = deque()
        self._recent_source_counts: Counter[str] = Counter()

    def process_packet(self, packet: Packet, timestamp: float | None = None) -> bool:
        """Record a supported packet, returning False for unknown packet types."""
        details = self._packet_details(packet)
        if details is None:
            return False

        source, destination, protocol, destination_port = details
        packet_time = (
            float(timestamp)
            if timestamp is not None
            else float(getattr(packet, "time", time.time()))
        )
        if not math.isfinite(packet_time):
            raise ValueError("timestamp must be finite")

        self.source_packet_counts[source] += 1
        self.destination_packet_counts[destination] += 1
        if protocol is not None:
            self.protocol_counts[protocol] += 1
        if destination_port is not None:
            self.destination_port_counts[destination_port] += 1
            self.destination_ports_by_source[source].add(destination_port)

        self._recent_packets.append((packet_time, source))
        self._recent_source_counts[source] += 1
        self._discard_expired_packets(packet_time)
        return True

    def get_window_stats(self, now: float | None = None) -> TrafficWindowStats:
        """Return the recent packet count and fixed-window packet rates."""
        current_time = time.time() if now is None else float(now)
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
        """Return source IPs that reached at least the configured port threshold."""
        return {
            source: len(ports)
            for source, ports in self.destination_ports_by_source.items()
            if len(ports) >= self.port_threshold
        }

    @staticmethod
    def _packet_details(
        packet: Packet,
    ) -> tuple[str, str, str | None, int | None] | None:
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
            network_packet = packet[ARP]
            source = network_packet.psrc
            destination = network_packet.pdst
            return source, destination, "ARP", None
        else:
            return None

        if packet.haslayer(TCP):
            return source, destination, "TCP", int(packet[TCP].dport)
        if packet.haslayer(UDP):
            return source, destination, "UDP", int(packet[UDP].dport)
        if is_icmp:
            return source, destination, "ICMP", None
        return source, destination, None, None

    def _discard_expired_packets(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._recent_packets and self._recent_packets[0][0] <= cutoff:
            _, source = self._recent_packets.popleft()
            self._recent_source_counts[source] -= 1
            if self._recent_source_counts[source] == 0:
                del self._recent_source_counts[source]
