from pathlib import Path
import json
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from scapy.all import Ether, IP, TCP
import streamlit as st
from streamlit.testing.v1 import AppTest

from dashboard.charts import (
    direction_chart,
    endpoint_chart,
    protocol_chart,
    traffic_history_chart,
)
from dashboard.monitoring import MonitoringService
from nids.config import DetectionConfig
from nids.database import NidsDatabase
from nids.models import SecurityAlert


class FakeCapture:
    def __init__(self, interface, count, started_event) -> None:
        self.interface = interface
        self.count = count
        self.started_event = started_event

    def capture(self, on_packet, on_idle, poll_interval, stop_event) -> None:
        for index, port in enumerate((80, 443, 8080)):
            packet = (
                Ether()
                / IP(src="192.0.2.10", dst="192.0.2.20")
                / TCP(sport=50000 + index, dport=port, flags="S")
            )
            packet.time = time.time() + index / 100
            on_packet(packet)
        self.started_event.set()
        while not stop_event.wait(poll_interval):
            on_idle()


class FakeCaptureFactory:
    def __init__(self, started_event) -> None:
        self.started_event = started_event
        self.instances = []

    def __call__(self, interface, count):
        capture = FakeCapture(interface, count, self.started_event)
        self.instances.append(capture)
        return capture


class FailingCapture:
    def __init__(self, interface, count) -> None:
        self.interface = interface
        self.count = count

    def capture(self, *args, **kwargs) -> None:
        raise OSError("simulated interface permission failure")


class MonitoringServiceTests(unittest.TestCase):
    def test_worker_is_unique_and_shares_live_stats_and_persisted_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "monitor.db"
            config = DetectionConfig(
                database_path=str(database_path),
                local_ips=("192.0.2.20",),
                port_scan_threshold=1,
                syn_flood_threshold=100,
                suspicious_packet_threshold=100,
            )
            worker_started = threading.Event()
            factory = FakeCaptureFactory(worker_started)
            service = MonitoringService(
                config,
                history_interval=0.01,
                poll_interval=0.01,
                capture_factory=factory,
            )

            self.assertTrue(service.start("fake0"))
            self.assertTrue(worker_started.wait(2))
            self.assertFalse(service.start("fake0"))
            data = service.get_data()
            self.assertEqual(data["status"], "running")
            self.assertEqual(data["interface"], "fake0")
            self.assertEqual(data["traffic"]["packet_count"], 3)
            self.assertEqual(data["traffic"]["destination_packet_counts"]["192.0.2.20"], 3)
            self.assertEqual(data["alerts"][0]["rule"], "port_scan")
            self.assertEqual(data["alerts"][0]["detected_ports"], [80, 443])
            self.assertTrue(service.stop(timeout=2))

            final_data = service.get_data()
            database = NidsDatabase(database_path)
            history = database.recent_traffic_history()

        self.assertEqual(final_data["status"], "stopped")
        self.assertTrue(history)
        self.assertEqual(len(factory.instances), 1)

    def test_capture_errors_are_reported_in_service_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            service = MonitoringService(
                DetectionConfig(
                    database_path=str(Path(directory) / "monitor.db"),
                    local_ips=("192.0.2.10",),
                ),
                capture_factory=FailingCapture,
            )
            with self.assertLogs("nids.dashboard", level="ERROR"):
                self.assertTrue(service.start("fake0"))
                deadline = time.monotonic() + 2
                while service.status not in {"error", "stopped"}:
                    if time.monotonic() >= deadline:
                        self.fail("capture worker did not finish")
                    time.sleep(0.01)
            self.assertEqual(service.status, "error")
            self.assertIn("simulated interface permission failure", service.get_data()["error"])


class DashboardChartTests(unittest.TestCase):
    def test_figures_render_protocol_direction_endpoint_and_history_data(self) -> None:
        protocols = protocol_chart({"TCP": 5, "UDP": 2})
        directions = direction_chart({"incoming": 3, "outgoing": 4})
        endpoints = endpoint_chart(
            {"192.0.2.10": 5}, {"192.0.2.20": 4}
        )
        history = traffic_history_chart(
            [
                {
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "packets_per_second": 1.5,
                }
            ]
        )

        self.assertEqual(list(protocols.data[0].labels), ["TCP", "UDP"])
        self.assertEqual(list(directions.data[0].x), ["incoming", "outgoing"])
        self.assertEqual(len(endpoints.data), 2)
        self.assertEqual(list(history.data[0].y), [1.5])

    def test_empty_figures_show_waiting_state(self) -> None:
        self.assertTrue(protocol_chart({}).layout.annotations)
        self.assertTrue(traffic_history_chart([]).layout.annotations)


class DashboardAppTests(unittest.TestCase):
    def test_app_renders_with_isolated_database_without_starting_capture(self) -> None:
        project_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "dashboard-config.json"
            database_path = Path(directory) / "dashboard.db"
            config_path.write_text(
                json.dumps({"database_path": str(database_path)}),
                encoding="utf-8",
            )
            database = NidsDatabase(database_path)
            database.initialize()
            database.save_alert(
                SecurityAlert(
                    source_ip="192.0.2.10",
                    destination_ip="192.0.2.20",
                    detected_ports=(80, 443),
                    timestamp="2026-01-01T00:00:00+00:00",
                    severity="medium",
                    rule="port_scan",
                    message="Port-diverse test alert.",
                    details={"port_count": 2},
                )
            )
            database.save_traffic_history(
                {"packet_count": 3, "packets_per_second": 1.5}
            )
            st.cache_resource.clear()
            try:
                with patch.dict(os.environ, {"NIDS_CONFIG": str(config_path)}):
                    app = AppTest.from_file(
                        str(project_root / "dashboard" / "app.py")
                    ).run(timeout=10)
            finally:
                st.cache_resource.clear()

        self.assertFalse(app.exception)
        self.assertTrue(any(box.label == "Capture interface" for box in app.selectbox))
        self.assertTrue(any(button.label == "Start monitoring" for button in app.button))
        self.assertTrue(any(button.label == "Stop monitoring" for button in app.button))
        self.assertTrue(any("port_scan" in item.label for item in app.expander))
        self.assertTrue(
            any("Port-diverse test alert." in item.value for item in app.markdown)
        )
        self.assertEqual(
            {tab.label for tab in app.tabs},
            {
                "Overview",
                "All alerts",
                "Port scans",
                "SYN-flood indicators",
                "ARP changes",
                "History",
            },
        )


if __name__ == "__main__":
    unittest.main()
