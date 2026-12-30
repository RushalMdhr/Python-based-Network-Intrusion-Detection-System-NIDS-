"""Thread-safe bridge between the Streamlit UI and the passive NIDS backend."""

from dataclasses import replace
from datetime import datetime, timezone
import logging
import math
import threading
import time
from typing import Callable

from scapy.packet import Packet

from nids.alert_manager import AlertManager
from nids.config import DetectionConfig
from nids.database import NidsDatabase
from nids.packet_capture import PacketCapture, get_interface_addresses
from nids.traffic_analysis import TrafficAnalyzer


class MonitoringService:
    """Own one capture worker and expose lock-protected dashboard snapshots."""

    def __init__(
        self,
        config: DetectionConfig,
        *,
        history_interval: float = 5.0,
        poll_interval: float = 0.5,
        capture_factory: Callable[..., PacketCapture] = PacketCapture,
    ) -> None:
        if not math.isfinite(history_interval) or history_interval <= 0:
            raise ValueError("history_interval must be finite and greater than zero")
        if not math.isfinite(poll_interval) or poll_interval <= 0:
            raise ValueError("poll_interval must be finite and greater than zero")

        self.config = config
        self.history_interval = history_interval
        self.poll_interval = poll_interval
        self.capture_factory = capture_factory
        self.database = NidsDatabase(config.database_path)
        self.database.initialize()
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop_event: threading.Event | None = None
        self._analyzer: TrafficAnalyzer | None = None
        self._status = "stopped"
        self._interface: str | None = None
        self._error: str | None = None
        self._started_at: str | None = None
        self._last_packet_at: str | None = None
        self._logger = logging.getLogger("nids.dashboard")

    @property
    def status(self) -> str:
        with self._lock:
            return self._status

    def start(self, interface: str | None) -> bool:
        """Start one capture thread; return False if a worker is already active."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._interface = interface
            self._status = "starting"
            self._error = None
            self._started_at = None
            self._last_packet_at = None
            self._analyzer = None
            stop_event = threading.Event()
            self._stop_event = stop_event
            worker = threading.Thread(
                target=self._run_capture,
                args=(interface, stop_event),
                name="nids-packet-capture",
                daemon=True,
            )
            self._thread = worker
            try:
                worker.start()
            except RuntimeError as error:
                self._status = "error"
                self._error = f"{type(error).__name__}: {error}"
                raise
            return True

    def stop(self, timeout: float = 3.0) -> bool:
        """Request cooperative shutdown and wait up to timeout seconds."""
        with self._lock:
            worker = self._thread
            stop_event = self._stop_event
            if worker is None or not worker.is_alive() or stop_event is None:
                return True
            self._status = "stopping"
            stop_event.set()
        worker.join(timeout=max(0.0, timeout))
        return not worker.is_alive()

    def get_data(self, alert_limit: int = 100, history_limit: int = 100) -> dict[str, object]:
        """Return a consistent live snapshot and persisted records."""
        with self._lock:
            analyzer = self._analyzer
            if analyzer is None:
                traffic: dict[str, object] = {
                    "packet_count": 0,
                    "packets_per_second": 0.0,
                    "packets_by_source": {},
                    "protocol_counts": dict.fromkeys(
                        ("TCP", "UDP", "ICMP", "ARP"), 0
                    ),
                    "direction_counts": dict.fromkeys(
                        ("incoming", "outgoing", "internal", "external", "unknown"),
                        0,
                    ),
                    "destination_port_counts": {},
                }
                window_stats = {
                    "packet_count": 0,
                    "packets_per_second": 0.0,
                    "packets_by_source": {},
                }
            else:
                traffic = analyzer.snapshot()
                stats = analyzer.get_window_stats()
                window_stats = {
                    "packet_count": stats.packet_count,
                    "packets_per_second": stats.packets_per_second,
                    "packets_by_source": stats.packets_by_source,
                }
            result: dict[str, object] = {
                "status": self._status,
                "interface": self._interface,
                "error": self._error,
                "started_at": self._started_at,
                "last_packet_at": self._last_packet_at,
                "traffic": traffic,
                "window_stats": window_stats,
            }

        result["alerts"] = self.database.recent_alerts(alert_limit)
        result["history"] = self.database.recent_traffic_history(history_limit)
        return result

    def _run_capture(
        self, interface: str | None, stop_event: threading.Event
    ) -> None:
        analyzer: TrafficAnalyzer | None = None
        alert_manager: AlertManager | None = None
        worker_error: Exception | None = None
        try:
            self.database.initialize()
            local_ips = self.config.local_ips or tuple(
                get_interface_addresses(interface)
            )
            worker_config = replace(self.config, local_ips=tuple(local_ips))
            analyzer = TrafficAnalyzer(detection_config=worker_config)
            alert_manager = AlertManager(self.database)
            with self._lock:
                self._analyzer = analyzer
                self._status = "running"
                self._started_at = datetime.now(timezone.utc).isoformat()
            last_history_at = time.monotonic()

            def publish_alerts() -> None:
                for alert in analyzer.drain_alerts():
                    alert_manager.publish(alert)

            def save_history_if_due() -> None:
                nonlocal last_history_at
                now = time.monotonic()
                if now - last_history_at >= self.history_interval:
                    self.database.save_traffic_history(analyzer.snapshot())
                    last_history_at = now

            def on_packet(packet: Packet) -> None:
                with self._lock:
                    analyzer.process_packet(packet)
                    self._last_packet_at = datetime.now(timezone.utc).isoformat()
                    publish_alerts()
                    save_history_if_due()

            def on_idle() -> None:
                with self._lock:
                    analyzer.flush_detections()
                    publish_alerts()
                    save_history_if_due()

            self.capture_factory(interface, count=0).capture(
                on_packet,
                on_idle=on_idle,
                poll_interval=self.poll_interval,
                stop_event=stop_event,
            )
        except Exception as error:
            worker_error = error
            self._logger.exception("Dashboard capture worker failed")
        finally:
            if analyzer is not None:
                try:
                    with self._lock:
                        analyzer.flush_detections()
                        if alert_manager is not None:
                            for alert in analyzer.drain_alerts():
                                alert_manager.publish(alert)
                        self.database.save_traffic_history(analyzer.snapshot())
                except Exception as error:
                    worker_error = error
                    self._logger.exception("Could not save final dashboard state")
            with self._lock:
                if worker_error is not None:
                    self._error = f"{type(worker_error).__name__}: {worker_error}"
                    self._status = "error"
                else:
                    self._status = "stopped"
