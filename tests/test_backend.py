from contextlib import redirect_stdout
from datetime import datetime
import io
import json
from pathlib import Path
import tempfile
from threading import Event
import unittest
from unittest.mock import Mock, patch

from scapy.all import ARP, Ether, ICMP, IP, TCP, UDP

from main import main
from nids.config import DetectionConfig
from nids.database import NidsDatabase
from nids.models import SecurityAlert
from nids.packet_capture import PacketCapture
from nids.traffic_analysis import TrafficAnalyzer


class DetectionRuleTests(unittest.TestCase):
    def assert_alert_contract(
        self,
        alert: SecurityAlert,
        *,
        rule: str,
        severity: str,
        source: str,
        destination: str,
        evidence_keys: set[str],
    ) -> None:
        self.assertEqual(alert.rule, rule)
        self.assertEqual(alert.severity, severity)
        self.assertEqual(alert.source_ip, source)
        self.assertEqual(alert.destination_ip, destination)
        self.assertTrue(alert.message)
        self.assertTrue(evidence_keys.issubset(alert.details))
        self.assertIsNotNone(datetime.fromisoformat(alert.timestamp).tzinfo)
        self.assertEqual(alert.as_dict()["rule"], rule)
        self.assertEqual(alert.as_dict()["message"], alert.message)
        self.assertEqual(alert.as_dict()["details"], alert.details)

        with tempfile.TemporaryDirectory() as directory:
            database = NidsDatabase(Path(directory) / "alerts.db")
            database.initialize()
            database.save_alert(alert)
            persisted = database.recent_alerts()[0]
        self.assertEqual(persisted["rule"], rule)
        self.assertEqual(persisted["severity"], severity)
        self.assertEqual(persisted["source_ip"], source)
        self.assertEqual(persisted["destination_ip"], destination)
        self.assertEqual(persisted["message"], alert.message)
        self.assertEqual(persisted["details"], alert.details)
        self.assertEqual(persisted["timestamp"], alert.timestamp)
        self.assertEqual(persisted["detected_ports"], list(alert.detected_ports))

    def test_port_scan_alert_scopes_distinct_syn_ports_to_one_target(self) -> None:
        analyzer = TrafficAnalyzer(
            detection_config=DetectionConfig(
                port_scan_threshold=2,
                syn_flood_threshold=20,
                suspicious_packet_threshold=20,
            )
        )
        for index, port in enumerate((80, 443, 8080, 8080)):
            packet = Ether() / IP(
                src="192.0.2.10", dst="192.0.2.20"
            ) / TCP(sport=50000 + index, dport=port, flags="S")
            analyzer.process_packet(packet, timestamp=10 + index / 10)

        alerts = analyzer.drain_alerts()
        self.assertEqual([alert.rule for alert in alerts], ["port_scan"])
        self.assertEqual(alerts[0].detected_ports, (80, 443, 8080))
        self.assert_alert_contract(
            alerts[0],
            rule="port_scan",
            severity="medium",
            source="192.0.2.10",
            destination="192.0.2.20",
            evidence_keys={"port_count", "window_seconds"},
        )

    def test_normal_https_dns_and_handshakes_do_not_alert(self) -> None:
        analyzer = TrafficAnalyzer(
            detection_config=DetectionConfig(
                port_scan_threshold=10,
                syn_flood_threshold=2,
                syn_incomplete_ratio_threshold=0.5,
                syn_handshake_timeout=1,
                suspicious_packet_threshold=100,
            )
        )
        for index, source_port in enumerate((50000, 50001)):
            packets = (
                Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
                    sport=source_port, dport=443, flags="S"
                ),
                Ether() / IP(src="192.0.2.20", dst="192.0.2.10") / TCP(
                    sport=443, dport=source_port, flags="SA"
                ),
                Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
                    sport=source_port, dport=443, flags="A"
                ),
            )
            for offset, packet in enumerate(packets):
                analyzer.process_packet(packet, timestamp=10 + index + offset / 10)

        dns = Ether() / IP(src="192.0.2.10", dst="192.0.2.53") / UDP(
            sport=53000, dport=53
        )
        analyzer.process_packet(dns, timestamp=12)
        analyzer.flush_detections(timestamp=20)
        self.assertEqual(analyzer.drain_alerts(), [])

    def test_direction_uses_configured_local_addresses(self) -> None:
        analyzer = TrafficAnalyzer(
            detection_config=DetectionConfig(
                local_ips=("192.0.2.10",),
                port_scan_threshold=20,
                syn_flood_threshold=20,
                suspicious_packet_threshold=20,
            )
        )
        incoming = Ether() / IP(src="198.51.100.1", dst="192.0.2.10") / ICMP()
        outgoing = Ether() / IP(src="192.0.2.10", dst="198.51.100.1") / ICMP()
        analyzer.process_packet(incoming, timestamp=10)
        analyzer.process_packet(outgoing, timestamp=10.1)
        self.assertEqual(analyzer.direction_counts["incoming"], 1)
        self.assertEqual(analyzer.direction_counts["outgoing"], 1)

    def test_syn_flood_indicator_uses_initial_syn_count_and_threshold(self) -> None:
        analyzer = TrafficAnalyzer(
            detection_config=DetectionConfig(
                window_seconds=10,
                port_scan_threshold=20,
                syn_flood_threshold=3,
                syn_incomplete_ratio_threshold=0.5,
                syn_handshake_timeout=1,
                suspicious_packet_threshold=20,
            )
        )
        packets = [
            (
                Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
                    sport=50000, dport=443, flags="S"
                ),
                10,
            ),
            (
                Ether() / IP(src="192.0.2.20", dst="192.0.2.10") / TCP(
                    sport=443, dport=50000, flags="SA"
                ),
                10.1,
            ),
            (
                Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
                    sport=50000, dport=443, flags="A"
                ),
                10.2,
            ),
            (
                Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
                    sport=50001, dport=443, flags="S"
                ),
                10.3,
            ),
            (
                Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
                    sport=50002, dport=443, flags="S"
                ),
                10.4,
            ),
            (
                Ether() / IP(src="192.0.2.20", dst="192.0.2.10") / TCP(
                    sport=443, dport=50002, flags="SA"
                ),
                10.5,
            ),
        ]
        for packet, timestamp in packets:
            analyzer.process_packet(packet, timestamp=timestamp)
        self.assertEqual(analyzer.drain_alerts(), [])

        analyzer.flush_detections(timestamp=11.5)
        alerts = analyzer.drain_alerts()
        self.assertEqual([alert.rule for alert in alerts], ["syn_flood_indicator"])
        self.assert_alert_contract(
            alerts[0],
            rule="syn_flood_indicator",
            severity="high",
            source="192.0.2.10",
            destination="192.0.2.20",
            evidence_keys={
                "syn_count",
                "incomplete_handshakes",
                "completed_handshakes",
                "incomplete_ratio",
                "handshake_timeout_seconds",
            },
        )
        self.assertEqual(alerts[0].details["syn_count"], 3)
        self.assertEqual(alerts[0].details["incomplete_handshakes"], 2)
        self.assertEqual(alerts[0].details["completed_handshakes"], 1)
        self.assertAlmostEqual(alerts[0].details["incomplete_ratio"], 2 / 3)

    def test_syn_activity_in_separate_windows_does_not_combine(self) -> None:
        analyzer = TrafficAnalyzer(
            detection_config=DetectionConfig(
                window_seconds=1,
                port_scan_threshold=20,
                syn_flood_threshold=2,
                syn_handshake_timeout=0.2,
                suspicious_packet_threshold=20,
            )
        )
        for timestamp, source_port in ((10.1, 50000), (11.1, 50001)):
            packet = Ether() / IP(
                src="192.0.2.10", dst="192.0.2.20"
            ) / TCP(sport=source_port, dport=443, flags="S")
            analyzer.process_packet(packet, timestamp=timestamp)
        analyzer.flush_detections(timestamp=12)
        self.assertEqual(analyzer.drain_alerts(), [])

    def test_packet_volume_indicator_counts_source_packets_in_window(self) -> None:
        analyzer = TrafficAnalyzer(
            detection_config=DetectionConfig(
                port_scan_threshold=20,
                syn_flood_threshold=20,
                suspicious_packet_threshold=3,
            )
        )
        packet = Ether() / IP(src="192.0.2.10", dst="198.51.100.1") / ICMP()
        for timestamp in (10, 10.1, 10.2):
            analyzer.process_packet(packet, timestamp=timestamp)

        alerts = analyzer.drain_alerts()
        self.assertEqual([alert.rule for alert in alerts], ["traffic_volume_spike"])
        self.assertEqual(alerts[0].details["packet_count"], 3)

    def test_arp_anomaly_requires_sender_ip_mac_mapping_change(self) -> None:
        analyzer = TrafficAnalyzer()
        baseline = Ether(src="00:11:22:33:44:55") / ARP(
            op=2,
            hwsrc="00:11:22:33:44:55",
            psrc="192.0.2.1",
            pdst="192.0.2.10",
        )
        changed = Ether(src="00:11:22:33:44:66") / ARP(
            op=2,
            hwsrc="00:11:22:33:44:66",
            psrc="192.0.2.1",
            pdst="192.0.2.10",
        )
        analyzer.process_packet(baseline, timestamp=10)
        analyzer.process_packet(baseline, timestamp=11)
        self.assertEqual(analyzer.drain_alerts(), [])

        analyzer.process_packet(changed, timestamp=12)
        alert = analyzer.drain_alerts()[0]
        self.assert_alert_contract(
            alert,
            rule="arp_mapping_change",
            severity="high",
            source="192.0.2.1",
            destination="192.0.2.10",
            evidence_keys={"previous_mac", "current_mac"},
        )
        self.assertEqual(alert.details["previous_mac"], "00:11:22:33:44:55")
        self.assertEqual(alert.details["current_mac"], "00:11:22:33:44:66")

    def test_expired_arp_mapping_change_is_not_reported(self) -> None:
        analyzer = TrafficAnalyzer(
            detection_config=DetectionConfig(arp_mapping_ttl=2)
        )
        for timestamp, mac in (
            (10, "00:11:22:33:44:55"),
            (12.1, "00:11:22:33:44:66"),
        ):
            packet = Ether(src=mac) / ARP(
                op=2, hwsrc=mac, psrc="192.0.2.1", pdst="192.0.2.10"
            )
            analyzer.process_packet(packet, timestamp=timestamp)
        self.assertEqual(analyzer.drain_alerts(), [])


class ConfigurationAndPersistenceTests(unittest.TestCase):
    def test_json_configuration_loads_and_normalizes_local_addresses(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            path.write_text(
                json.dumps(
                    {
                        "window_seconds": 5,
                        "port_scan_threshold": 4,
                        "local_ips": ["192.0.2.10"],
                    }
                ),
                encoding="utf-8",
            )
            config = DetectionConfig.from_file(path)

        self.assertEqual(config.window_seconds, 5.0)
        self.assertEqual(config.port_scan_threshold, 4)
        self.assertEqual(config.local_ips, ("192.0.2.10",))

    def test_unknown_configuration_settings_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            path.write_text('{"unknown": 1}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown configuration"):
                DetectionConfig.from_file(path)

    def test_syn_incomplete_ratio_must_be_in_unit_interval(self) -> None:
        for value in (0, -0.1, 1.1, float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    DetectionConfig(syn_incomplete_ratio_threshold=value)

    def test_alert_and_history_are_persisted_and_readable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = NidsDatabase(Path(directory) / "nids.db")
            database.initialize()
            alert = SecurityAlert(
                source_ip="192.0.2.10",
                destination_ip="192.0.2.20",
                detected_ports=(80, 443),
                timestamp="2026-01-01T00:00:00+00:00",
                severity="medium",
                rule="port_scan",
                message="Test alert",
                details={"port_count": 2},
            )
            alert_id = database.save_alert(alert)
            history_id = database.save_traffic_history(
                {
                    "packet_count": 12,
                    "packets_per_second": 1.2,
                    "protocol_counts": {"TCP": 12},
                },
                timestamp="2026-01-01T00:00:01+00:00",
            )
            loaded_alert = database.recent_alerts()[0]
            loaded_history = database.recent_traffic_history()[0]

        self.assertEqual(loaded_alert["id"], alert_id)
        self.assertEqual(loaded_alert["rule"], "port_scan")
        self.assertEqual(loaded_alert["details"]["port_count"], 2)
        self.assertEqual(loaded_history["id"], history_id)
        self.assertEqual(loaded_history["snapshot"]["packet_count"], 12)

    def test_in_memory_database_remains_available_between_operations(self) -> None:
        database = NidsDatabase(":memory:")
        database.initialize()
        database.save_traffic_history({"packet_count": 0, "packets_per_second": 0})
        self.assertEqual(len(database.recent_traffic_history()), 1)


class PacketCaptureTests(unittest.TestCase):
    @patch("nids.packet_capture.sniff")
    def test_capture_uses_passive_non_storing_scapy_sniff(self, sniff) -> None:
        callback = lambda packet: None
        PacketCapture(interface="test0", count=5).capture(callback)
        sniff.assert_called_once_with(
            iface="test0", count=5, prn=callback, store=False
        )

    def test_capture_rejects_negative_packet_count(self) -> None:
        with self.assertRaises(ValueError):
            PacketCapture(count=-1)

    @patch("nids.packet_capture.sniff")
    def test_capture_runs_idle_callback_after_timed_sniff_cycle(self, sniff) -> None:
        packet = Ether()
        callback = Mock()
        on_idle = Mock()

        def capture_once(**kwargs) -> None:
            kwargs["prn"](packet)

        sniff.side_effect = capture_once
        PacketCapture(count=1).capture(callback, on_idle=on_idle, poll_interval=0.25)
        callback.assert_called_once_with(packet)
        on_idle.assert_called_once_with()
        self.assertEqual(sniff.call_args.kwargs["timeout"], 0.25)

    @patch("nids.packet_capture.sniff")
    def test_capture_stop_event_exits_after_bounded_sniff_cycle(self, sniff) -> None:
        stop_event = Event()

        def stop_after_cycle(**kwargs) -> None:
            stop_event.set()

        sniff.side_effect = stop_after_cycle
        on_idle = Mock()
        PacketCapture().capture(
            Mock(),
            on_idle=on_idle,
            poll_interval=0.25,
            stop_event=stop_event,
        )
        sniff.assert_called_once()
        on_idle.assert_called_once_with()
        self.assertEqual(sniff.call_args.kwargs["timeout"], 0.25)


class CommandLineIntegrationTests(unittest.TestCase):
    def test_capture_flow_persists_alerts_and_final_history(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "capture.db"
            packets = [
                Ether() / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(
                    sport=50000 + index, dport=443, flags="S"
                )
                for index in range(2)
            ]

            for index, packet in enumerate(packets):
                packet.time = 10 + index / 10

            def fake_capture(_capture, callback, on_idle) -> None:
                for packet in packets:
                    callback(packet)
                on_idle()

            output = io.StringIO()
            with patch("main.PacketCapture.capture", fake_capture):
                with redirect_stdout(output):
                    result = main(
                        [
                            "--db-path",
                            str(database_path),
                            "--local-ip",
                            "192.0.2.20",
                            "--syn-flood-threshold",
                            "2",
                            "--port-scan-threshold",
                            "20",
                            "--suspicious-packet-threshold",
                            "20",
                        ]
                    )

            database = NidsDatabase(database_path)
            alerts = database.recent_alerts()
            history = database.recent_traffic_history()

        self.assertEqual(result, 0)
        self.assertIn("syn_flood_indicator", output.getvalue())
        self.assertEqual([alert["rule"] for alert in alerts], ["syn_flood_indicator"])
        self.assertEqual(history[0]["packet_count"], 2)


if __name__ == "__main__":
    unittest.main()
