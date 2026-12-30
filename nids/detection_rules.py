"""Independent, passive detection rules operating on normalized packet details."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import math

from nids.config import DetectionConfig
from nids.models import PacketDetails, SecurityAlert


def _timestamp(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


class PortScanDetector:
    """Detect port-diverse TCP SYN or UDP attempts in fixed time windows."""

    def __init__(self, window_seconds: float = 10.0, port_threshold: int = 10) -> None:
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a finite number greater than zero")
        if port_threshold <= 0:
            raise ValueError("port_threshold must be greater than zero")
        self.window_seconds = window_seconds
        self.port_threshold = port_threshold
        self._ports_by_window: dict[tuple[str, str, int], set[int]] = defaultdict(set)
        self._alerted_windows: set[tuple[str, str, int]] = set()
        self._last_cleanup_window: int | None = None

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

        window = math.floor(timestamp / self.window_seconds)
        self._remove_old_windows(window)
        key = (details.source, details.destination, window)
        ports = self._ports_by_window[key]
        ports.add(details.destination_port)
        if len(ports) <= self.port_threshold or key in self._alerted_windows:
            return None

        self._alerted_windows.add(key)
        return SecurityAlert(
            source_ip=details.source,
            destination_ip=details.destination,
            detected_ports=tuple(sorted(ports)),
            timestamp=_timestamp(timestamp),
            severity="medium",
            rule="port_scan",
            message="Port-diverse connection attempts may indicate scanning; investigate before concluding.",
            details={"port_count": len(ports), "window_seconds": self.window_seconds},
        )

    def _remove_old_windows(self, current_window: int) -> None:
        if (
            self._last_cleanup_window is not None
            and current_window <= self._last_cleanup_window
        ):
            return
        expired = [key for key in self._ports_by_window if key[2] < current_window]
        for key in expired:
            del self._ports_by_window[key]
            self._alerted_windows.discard(key)
        self._last_cleanup_window = current_window


@dataclass
class _PendingHandshake:
    window_key: tuple[str, str, int]
    started_at: float
    saw_syn_ack: bool = False


class SynFloodDetector:
    """Detect high SYN volume combined with timed-out TCP handshakes."""

    def __init__(
        self,
        window_seconds: float,
        threshold: int,
        incomplete_ratio_threshold: float = 0.5,
        handshake_timeout: float = 3.0,
    ) -> None:
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a finite number greater than zero")
        if threshold <= 0:
            raise ValueError("threshold must be greater than zero")
        if (
            not math.isfinite(incomplete_ratio_threshold)
            or not 0 < incomplete_ratio_threshold <= 1
        ):
            raise ValueError("incomplete_ratio_threshold must be in (0, 1]")
        if not math.isfinite(handshake_timeout) or handshake_timeout <= 0:
            raise ValueError("handshake_timeout must be a finite number greater than zero")
        self.window_seconds = window_seconds
        self.threshold = threshold
        self.incomplete_ratio_threshold = incomplete_ratio_threshold
        self.handshake_timeout = handshake_timeout
        self._syn_counts: dict[tuple[str, str, int], int] = defaultdict(int)
        self._incomplete_counts: dict[tuple[str, str, int], int] = defaultdict(int)
        self._completed_counts: dict[tuple[str, str, int], int] = defaultdict(int)
        self._pending: dict[
            tuple[str, int, str, int], list[_PendingHandshake]
        ] = defaultdict(list)
        self._alerted: set[tuple[str, str, int]] = set()
        self._last_cleanup_window: int | None = None
        self._next_expiration: float | None = None

    def process_packet(
        self, details: PacketDetails, timestamp: float
    ) -> list[SecurityAlert]:
        alerts = self._expire_pending(timestamp)
        window = math.floor(timestamp / self.window_seconds)
        self._remove_old_windows(window, timestamp)

        if details.protocol != "TCP":
            return alerts

        flags = details.tcp_flags
        is_syn = bool(flags & 0x02)
        is_ack = bool(flags & 0x10)
        if details.source_port is None or details.destination_port is None:
            return alerts

        connection = (
            details.source,
            details.source_port,
            details.destination,
            details.destination_port,
        )
        if is_syn and not is_ack:
            window_key = (details.source, details.destination, window)
            self._syn_counts[window_key] += 1
            self._pending[connection].append(
                _PendingHandshake(window_key, timestamp)
            )
            expiration = timestamp + self.handshake_timeout
            if self._next_expiration is None or expiration < self._next_expiration:
                self._next_expiration = expiration
        elif is_syn and is_ack:
            reverse_connection = (
                details.destination,
                details.destination_port,
                details.source,
                details.source_port,
            )
            for pending in self._pending.get(reverse_connection, ()):
                pending.saw_syn_ack = True
        elif is_ack:
            pending_attempts = self._pending.get(connection, [])
            if pending_attempts and any(
                attempt.saw_syn_ack for attempt in pending_attempts
            ):
                for attempt in pending_attempts:
                    self._completed_counts[attempt.window_key] += 1
                del self._pending[connection]
                self._update_next_expiration()

        return alerts

    def flush(self, timestamp: float) -> list[SecurityAlert]:
        """Expire timed-out handshakes even when no new packet arrives."""
        return self._expire_pending(timestamp)

    def _expire_pending(self, timestamp: float) -> list[SecurityAlert]:
        if self._next_expiration is None or timestamp < self._next_expiration:
            return []

        expired_windows: set[tuple[str, str, int]] = set()
        for connection, attempts in list(self._pending.items()):
            remaining = []
            for attempt in attempts:
                if timestamp - attempt.started_at >= self.handshake_timeout:
                    self._incomplete_counts[attempt.window_key] += 1
                    expired_windows.add(attempt.window_key)
                else:
                    remaining.append(attempt)
            if remaining:
                self._pending[connection] = remaining
            else:
                del self._pending[connection]
        self._update_next_expiration()

        alerts = []
        for key in expired_windows:
            alert = self._build_alert(key, timestamp)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _build_alert(
        self, key: tuple[str, str, int], timestamp: float
    ) -> SecurityAlert | None:
        syn_count = self._syn_counts.get(key, 0)
        incomplete_count = self._incomplete_counts.get(key, 0)
        incomplete_ratio = incomplete_count / syn_count if syn_count else 0.0
        if (
            syn_count < self.threshold
            or incomplete_ratio < self.incomplete_ratio_threshold
            or key in self._alerted
        ):
            return None

        source, destination, window = key
        completed_count = self._completed_counts.get(key, 0)
        pending_count = max(syn_count - incomplete_count - completed_count, 0)
        self._alerted.add(key)
        return SecurityAlert(
            source_ip=source,
            destination_ip=destination,
            detected_ports=(),
            timestamp=_timestamp(timestamp),
            severity="high",
            rule="syn_flood_indicator",
            message=(
                "High initial SYN volume and timed-out TCP handshakes indicate "
                "possible SYN-flood behavior; verify the destination and capture visibility."
            ),
            details={
                "syn_count": syn_count,
                "incomplete_handshakes": incomplete_count,
                "completed_handshakes": completed_count,
                "pending_handshakes": pending_count,
                "incomplete_ratio": incomplete_ratio,
                "syn_threshold": self.threshold,
                "incomplete_ratio_threshold": self.incomplete_ratio_threshold,
                "handshake_timeout_seconds": self.handshake_timeout,
                "window_seconds": self.window_seconds,
                "window_number": window,
            },
        )

    def _update_next_expiration(self) -> None:
        expirations = [
            attempt.started_at + self.handshake_timeout
            for attempts in self._pending.values()
            for attempt in attempts
        ]
        self._next_expiration = min(expirations) if expirations else None

    def _remove_old_windows(self, current_window: int, timestamp: float) -> None:
        if (
            self._last_cleanup_window is not None
            and current_window <= self._last_cleanup_window
        ):
            return
        tracked_keys = set(self._syn_counts) | set(self._incomplete_counts)
        expired = [
            key
            for key in tracked_keys
            if (key[2] + 1) * self.window_seconds + self.handshake_timeout
            <= timestamp
        ]
        for key in expired:
            self._syn_counts.pop(key, None)
            self._incomplete_counts.pop(key, None)
            self._completed_counts.pop(key, None)
            self._alerted.discard(key)
        self._last_cleanup_window = current_window


class SuspiciousTrafficDetector:
    """Detect a configured packet-volume spike from one source in a time window."""

    def __init__(self, window_seconds: float, threshold: int) -> None:
        self.window_seconds = window_seconds
        self.threshold = threshold
        self._counts: dict[tuple[str, int], int] = defaultdict(int)
        self._alerted: set[tuple[str, int]] = set()
        self._last_cleanup_window: int | None = None

    def process_packet(
        self, details: PacketDetails, timestamp: float
    ) -> SecurityAlert | None:
        window = math.floor(timestamp / self.window_seconds)
        self._remove_old_windows(window)
        key = (details.source, window)
        self._counts[key] += 1
        if self._counts[key] < self.threshold or key in self._alerted:
            return None

        self._alerted.add(key)
        return SecurityAlert(
            source_ip=details.source,
            destination_ip=details.destination,
            detected_ports=(),
            timestamp=_timestamp(timestamp),
            severity="medium",
            rule="traffic_volume_spike",
            message="A source reached the configured packet-volume threshold; verify whether this is expected traffic.",
            details={
                "packet_count": self._counts[key],
                "threshold": self.threshold,
                "window_seconds": self.window_seconds,
            },
        )

    def _remove_old_windows(self, current_window: int) -> None:
        if (
            self._last_cleanup_window is not None
            and current_window <= self._last_cleanup_window
        ):
            return
        expired = [key for key in self._counts if key[1] < current_window]
        for key in expired:
            del self._counts[key]
            self._alerted.discard(key)
        self._last_cleanup_window = current_window


class ArpAnomalyDetector:
    """Detect an IPv4 address being advertised by different ARP sender MACs."""

    def __init__(self, mapping_ttl: float) -> None:
        self.mapping_ttl = mapping_ttl
        self._observed: dict[str, tuple[str, float]] = {}
        self._alerted: dict[str, float] = {}
        self._last_cleanup_time: float | None = None

    def process_packet(
        self, details: PacketDetails, timestamp: float
    ) -> SecurityAlert | None:
        if (
            details.protocol != "ARP"
            or not details.source_mac
            or details.source in {"", "0.0.0.0"}
        ):
            return None

        cutoff = timestamp - self.mapping_ttl
        if (
            self._last_cleanup_time is None
            or timestamp - self._last_cleanup_time >= min(self.mapping_ttl, 1.0)
        ):
            self._observed = {
                address: mapping
                for address, mapping in self._observed.items()
                if mapping[1] > cutoff
            }
            self._alerted = {
                address: alerted_at
                for address, alerted_at in self._alerted.items()
                if alerted_at > cutoff
            }
            self._last_cleanup_time = timestamp

        previous = self._observed.get(details.source)
        if previous is not None and previous[1] <= cutoff:
            previous = None
        self._observed[details.source] = (details.source_mac, timestamp)
        if previous is None or previous[0].lower() == details.source_mac.lower():
            return None

        alerted_at = self._alerted.get(details.source)
        if alerted_at is not None and alerted_at > cutoff:
            return None
        self._alerted[details.source] = timestamp
        return SecurityAlert(
            source_ip=details.source,
            destination_ip=details.destination,
            detected_ports=(),
            timestamp=_timestamp(timestamp),
            severity="high",
            rule="arp_mapping_change",
            message="An ARP sender IP was observed with a different MAC address; verify whether the change is legitimate.",
            details={"previous_mac": previous[0], "current_mac": details.source_mac},
        )


class DetectionEngine:
    """Run each configured detection rule against an analyzed packet."""

    def __init__(self, config: DetectionConfig) -> None:
        self.port_scan_detector = PortScanDetector(
            config.window_seconds, config.port_scan_threshold
        )
        self.syn_flood_detector = SynFloodDetector(
            config.window_seconds,
            config.syn_flood_threshold,
            config.syn_incomplete_ratio_threshold,
            config.syn_handshake_timeout,
        )
        self.detectors = (
            self.port_scan_detector,
            self.syn_flood_detector,
            SuspiciousTrafficDetector(
                config.window_seconds, config.suspicious_packet_threshold
            ),
            ArpAnomalyDetector(config.arp_mapping_ttl),
        )

    def process_packet(
        self, details: PacketDetails, timestamp: float
    ) -> list[SecurityAlert]:
        alerts: list[SecurityAlert] = []
        for detector in self.detectors:
            alert = detector.process_packet(details, timestamp)
            if isinstance(alert, list):
                alerts.extend(alert)
            elif alert is not None:
                alerts.append(alert)
        return alerts

    def flush(self, timestamp: float) -> list[SecurityAlert]:
        return self.syn_flood_detector.flush(timestamp)
