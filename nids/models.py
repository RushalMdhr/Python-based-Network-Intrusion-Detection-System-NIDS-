"""Data objects shared by packet analysis, detection, and persistence."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PacketDetails:
    source: str
    destination: str
    protocol: str | None
    destination_port: int | None
    source_port: int | None
    direction: str
    tcp_flags: int = 0
    source_mac: str | None = None
    arp_operation: int | None = None


@dataclass(frozen=True)
class SecurityAlert:
    source_ip: str
    destination_ip: str
    detected_ports: tuple[int, ...]
    timestamp: str
    severity: str
    rule: str = "port_scan"
    message: str = ""
    details: dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "detected_ports": list(self.detected_ports),
            "timestamp": self.timestamp,
            "severity": self.severity,
            "rule": self.rule,
            "message": self.message,
            "details": self.details,
        }


@dataclass(frozen=True)
class TrafficWindowStats:
    packet_count: int
    packets_per_second: float
    packets_by_source: dict[str, int]
    packets_per_second_by_source: dict[str, float]
