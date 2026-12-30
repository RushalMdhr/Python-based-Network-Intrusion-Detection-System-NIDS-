"""Command-line entry point for the passive network intrusion monitor."""

import argparse
from dataclasses import replace
import ipaddress
import json
import logging
import math
import sqlite3
import time

from scapy.all import ARP, IP, IPv6, TCP, UDP
from scapy.error import Scapy_Exception
from scapy.packet import Packet

from nids.alert_manager import AlertManager
from nids.config import DetectionConfig
from nids.database import NidsDatabase
from nids.packet_capture import PacketCapture, get_interface_addresses
from nids.traffic_analysis import TrafficAnalyzer


def summarize_packet(packet: Packet) -> str:
    if packet.haslayer(IP):
        network_packet = packet[IP]
        source = network_packet.src
        destination = network_packet.dst
        protocol_number = network_packet.proto
        protocol = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(
            protocol_number, f"IP protocol {protocol_number}"
        )
    elif packet.haslayer(IPv6):
        network_packet = packet[IPv6]
        source = network_packet.src
        destination = network_packet.dst
        protocol = "IPv6"
    elif packet.haslayer(ARP):
        network_packet = packet[ARP]
        source = network_packet.psrc
        destination = network_packet.pdst
        protocol = "ARP"
    else:
        return "Unrecognized packet"

    if packet.haslayer(TCP):
        transport_packet = packet[TCP]
        protocol = f"TCP {transport_packet.sport} -> {transport_packet.dport}"
    elif packet.haslayer(UDP):
        transport_packet = packet[UDP]
        protocol = f"UDP {transport_packet.sport} -> {transport_packet.dport}"

    return f"{source} -> {destination} | {protocol}"


def non_negative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a whole number") from error
    if number < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")
    return number


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a number") from error
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return number


def positive_int(value: str) -> int:
    number = non_negative_int(value)
    if number == 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def unit_ratio(value: str) -> float:
    number = positive_float(value)
    if number > 1:
        raise argparse.ArgumentTypeError("must be no greater than 1")
    return number


def ip_address_arg(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a valid IP address") from error


def print_analysis_summary(analyzer: TrafficAnalyzer) -> None:
    window_stats = analyzer.get_window_stats()
    print("\n--- Traffic analysis ---")
    print(f"Packets by source IP: {dict(analyzer.source_packet_counts)}")
    print(f"Packets by destination IP: {dict(analyzer.destination_packet_counts)}")
    print(f"Packets by protocol: {dict(analyzer.protocol_counts)}")
    print(f"Packets by direction: {dict(analyzer.direction_counts)}")
    print(f"Packets by destination port: {dict(analyzer.destination_port_counts)}")
    print(f"TCP initial SYN packets by endpoint: {dict(analyzer.tcp_syn_packet_counts)}")
    print(
        "Completed TCP handshakes by endpoint: "
        f"{dict(analyzer.tcp_established_connection_counts)}"
    )
    print(
        f"Packets in last {analyzer.window_seconds:g}s: "
        f"{window_stats.packet_count} "
        f"({window_stats.packets_per_second:.2f} packets/second)"
    )
    print(f"Recent packets by source IP: {window_stats.packets_by_source}")
    print(f"Security alerts generated: {len(analyzer.alerts)}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Passively capture and analyze network traffic."
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--init-db", action="store_true", help="initialize the SQLite database and exit"
    )
    actions.add_argument(
        "--show-alerts", action="store_true", help="print stored alerts and exit"
    )
    actions.add_argument(
        "--show-history", action="store_true", help="print stored monitoring history and exit"
    )
    parser.add_argument("--interface", help="network interface to capture on")
    parser.add_argument(
        "--count",
        type=non_negative_int,
        default=0,
        help="number of packets to capture; 0 captures until interrupted",
    )
    parser.add_argument(
        "--window-seconds",
        type=positive_float,
        help="fixed detection and statistics window in seconds",
    )
    parser.add_argument(
        "--port-threshold",
        "--port-scan-threshold",
        dest="port_scan_threshold",
        type=positive_int,
        help="port-scan alert occurs after this many distinct ports (default: 10)",
    )
    parser.add_argument(
        "--syn-flood-threshold",
        type=positive_int,
        help="initial SYN packets from one source to one target before evaluating an alert",
    )
    parser.add_argument(
        "--syn-incomplete-ratio-threshold",
        type=unit_ratio,
        help="minimum timed-out SYN ratio required for a SYN-flood indicator (0, 1]",
    )
    parser.add_argument(
        "--syn-handshake-timeout",
        type=positive_float,
        help="seconds without a completed TCP handshake before it is counted incomplete",
    )
    parser.add_argument(
        "--suspicious-packet-threshold",
        type=positive_int,
        help="packets from one source in a window before a volume alert",
    )
    parser.add_argument(
        "--arp-mapping-ttl",
        type=positive_float,
        help="seconds to retain an ARP IP-to-MAC observation",
    )
    parser.add_argument(
        "--local-ip",
        action="append",
        type=ip_address_arg,
        help="local address used for direction classification; repeatable",
    )
    parser.add_argument(
        "--config",
        dest="config_path",
        help="optional JSON file containing detection settings",
    )
    parser.add_argument(
        "--db-path", help="SQLite database path (overrides the JSON setting)"
    )
    parser.add_argument(
        "--history-interval",
        type=positive_float,
        default=10.0,
        help="seconds between traffic-history snapshots (default: 10)",
    )
    parser.add_argument(
        "--limit", type=positive_int, default=50, help="number of stored records to show"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logger = logging.getLogger("nids")

    try:
        config = (
            DetectionConfig.from_file(args.config_path)
            if args.config_path
            else DetectionConfig()
        )
        overrides = {
            name: value
            for name, value in (
                ("window_seconds", args.window_seconds),
                ("port_scan_threshold", args.port_scan_threshold),
                ("syn_flood_threshold", args.syn_flood_threshold),
                (
                    "syn_incomplete_ratio_threshold",
                    args.syn_incomplete_ratio_threshold,
                ),
                ("syn_handshake_timeout", args.syn_handshake_timeout),
                ("suspicious_packet_threshold", args.suspicious_packet_threshold),
                ("arp_mapping_ttl", args.arp_mapping_ttl),
            )
            if value is not None
        }
        if args.db_path is not None:
            overrides["database_path"] = args.db_path
        if args.local_ip is not None:
            overrides["local_ips"] = tuple(args.local_ip)
        config = replace(config, **overrides)

        database = NidsDatabase(config.database_path)
        database.initialize()
        if args.init_db:
            print(f"Initialized NIDS database: {config.database_path}")
            return 0
        if args.show_alerts:
            print(json.dumps(database.recent_alerts(args.limit), indent=2))
            return 0
        if args.show_history:
            print(json.dumps(database.recent_traffic_history(args.limit), indent=2))
            return 0

        if not config.local_ips:
            config = replace(
                config, local_ips=tuple(get_interface_addresses(args.interface))
            )
        analyzer = TrafficAnalyzer(detection_config=config)
        alert_manager = AlertManager(database)
        last_history_at = time.monotonic()

        def publish_alerts() -> None:
            for alert in analyzer.drain_alerts():
                alert_manager.publish(alert)
                print(
                    f"SECURITY ALERT [{alert.severity.upper()}] "
                    f"timestamp={alert.timestamp} rule={alert.rule}: "
                    f"{alert.source_ip} -> {alert.destination_ip} | "
                    f"{alert.message} | detected_ports={alert.detected_ports} "
                    f"| evidence={alert.details}"
                )

        def save_periodic_history() -> None:
            nonlocal last_history_at
            now = time.monotonic()
            if now - last_history_at >= args.history_interval:
                database.save_traffic_history(analyzer.snapshot())
                last_history_at = now

        def handle_packet(packet: Packet) -> None:
            analyzer.process_packet(packet)
            print(summarize_packet(packet))
            publish_alerts()
            save_periodic_history()

        def handle_idle() -> None:
            analyzer.flush_detections()
            publish_alerts()
            save_periodic_history()

        print("Starting passive packet capture. Press Ctrl+C to stop.")
        try:
            PacketCapture(args.interface, args.count).capture(
                handle_packet, on_idle=handle_idle
            )
        except KeyboardInterrupt:
            print("\nPacket capture stopped.")
        handle_idle()
        database.save_traffic_history(analyzer.snapshot())
        print_analysis_summary(analyzer)
        return 0
    except (OSError, RuntimeError, Scapy_Exception, sqlite3.Error, ValueError) as error:
        logger.error("NIDS operation failed: %s", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
