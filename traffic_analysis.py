from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import math
import time
from typing import Deque, Iterable

from scapy.all import ARP, IP, IPv6, TCP, UDP
from scapy.packet import Packet


@dataclass(frozen=True)
class TrafficWindowStats:
    packet_count: int
    packets_per_second: float
    packets_by_source: dict[str, int]
    packets_per_second_by_source: dict[str, float]


@dataclass(frozen=True)
class PacketDetails:
    source: str
    destination: str
    protocol: str | None
    destination_port: int | None
    source_port: int | None
    direction: str
    tcp_flags: int = 0


@dataclass(frozen=True)
class SecurityAlert:
    source_ip: str
    destination_ip: str
    detected_ports: tuple[int, ...]
    timestamp: str
    severity: str

    def as_dict(self) -> dict[str, object]:
        return {
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "detected_ports": list(self.detected_ports),
            "timestamp": self.timestamp,
            "severity": self.severity,
        }


class PortScanDetector:
    """Detect port-diverse connection attempts within fixed time windows."""

    def __init__(self, window_seconds: float = 10.0, port_threshold: int = 10) -> None:
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a finite number greater than zero")
        if port_threshold <= 0:
            raise ValueError("port_threshold must be greater than zero")

        self.window_seconds = window_seconds
        self.port_threshold = port_threshold
        self._ports_by_window: dict[tuple[str, str, int], set[int]] = defaultdict(set)
        self._alerted_windows: set[tuple[str, str, int]] = set()

    def process_packet(
        self, details: PacketDetails, timestamp: float
    ) -> SecurityAlert | None:
        if details.destination_port is None or details.protocol not in {"TCP", "UDP"}:
            return None

        is_tcp_syn = details.protocol == "TCP" and (
            details.tcp_flags & 0x02 and not details.tcp_flags & 0x10
        )
        if details.protocol == "TCP" and not is_tcp_syn:
            return None

        window_number = math.floor(timestamp / self.window_seconds)
        self._remove_old_windows(window_number)
        window_key = (details.source, details.destination, window_number)
        self._ports_by_window[window_key].add(details.destination_port)

        if (
            len(self._ports_by_window[window_key]) <= self.port_threshold
            or window_key in self._alerted_windows
        ):
            return None

        self._alerted_windows.add(window_key)
        return SecurityAlert(
            source_ip=details.source,
            destination_ip=details.destination,
            detected_ports=tuple(sorted(self._ports_by_window[window_key])),
            timestamp=datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
            severity="medium",
        )

    def _remove_old_windows(self, current_window: int) -> None:
        expired = {
            key for key in self._ports_by_window if key[2] < current_window
        }
        for key in expired:
            del self._ports_by_window[key]
            self._alerted_windows.discard(key)


class TrafficAnalyzer:
    """Accumulate traffic statistics and provide alerts for later consumers."""

    def __init__(
        self,
        window_seconds: float = 10.0,
        port_threshold: int = 10,
        local_ips: Iterable[str] = (),
    ) -> None:
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a finite number greater than zero")
        if port_threshold <= 0:
            raise ValueError("port_threshold must be greater than zero")

        self.window_seconds = window_seconds
        self.port_threshold = port_threshold
        self.local_ips = {str(ipaddress.ip_address(address)) for address in local_ips}
        self.source_packet_counts: Counter[str] = Counter()
        self.destination_packet_counts: Counter[str] = Counter()
        self.protocol_counts: Counter[str] = Counter(
            {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0}
        )
        self.direction_counts: Counter[str] = Counter(
            {"incoming": 0, "outgoing": 0, "internal": 0, "external": 0, "unknown": 0}
        )
        self.destination_port_counts: Counter[int] = Counter()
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
        self.port_scan_detector = PortScanDetector(window_seconds, port_threshold)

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
            self.unique_destination_ports_by_endpoint[
                (details.source, details.destination)
            ].add(details.destination_port)

        self._track_tcp_handshake(details, packet_time)
        alert = self.port_scan_detector.process_packet(details, packet_time)
        if alert is not None:
            self.alerts.append(alert)
            self._new_alerts.append(alert)

        self._recent_packets.append((packet_time, details.source))
        self._recent_source_counts[details.source] += 1
        self._discard_expired_packets(packet_time)
        return True

    def drain_alerts(self) -> list[SecurityAlert]:
        """Return alerts not yet consumed by the capture display."""
        new_alerts = list(self._new_alerts)
        self._new_alerts.clear()
        return new_alerts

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
            network_packet = packet[ARP]
            source = network_packet.psrc
            destination = network_packet.pdst
            return PacketDetails(
                source, destination, "ARP", None, None, self._direction(source, destination)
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
