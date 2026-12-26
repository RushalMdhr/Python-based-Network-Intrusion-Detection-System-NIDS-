import argparse
import math

from scapy.all import ARP, IP, IPv6, TCP, UDP, sniff
from scapy.packet import Packet

from traffic_analysis import TrafficAnalyzer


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


def print_analysis_summary(analyzer: TrafficAnalyzer) -> None:
    window_stats = analyzer.get_window_stats()
    print("\n--- Traffic analysis ---")
    print(f"Packets by source IP: {dict(analyzer.source_packet_counts)}")
    print(f"Packets by destination IP: {dict(analyzer.destination_packet_counts)}")
    print(f"Packets by protocol: {dict(analyzer.protocol_counts)}")
    print(f"Packets by destination port: {dict(analyzer.destination_port_counts)}")
    print(
        f"Packets in last {analyzer.window_seconds:g}s: "
        f"{window_stats.packet_count} "
        f"({window_stats.packets_per_second:.2f} packets/second)"
    )
    print(f"Recent packets by source IP: {window_stats.packets_by_source}")
    print(
        "Sources contacting many destination ports "
        f"(threshold {analyzer.port_threshold}): "
        f"{analyzer.get_port_scan_candidates()}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Capture, summarize, and analyze network packets."
    )
    parser.add_argument(
        "--interface",
        help="network interface to capture on (default: Scapy chooses one)",
    )
    parser.add_argument(
        "--count",
        type=non_negative_int,
        default=0,
        help="number of packets to capture; 0 captures until interrupted",
    )
    parser.add_argument(
        "--window-seconds",
        type=positive_float,
        default=10.0,
        help="sliding time window used for recent packet frequency (default: 10)",
    )
    parser.add_argument(
        "--port-threshold",
        type=positive_int,
        default=10,
        help="distinct destination ports from one source that flag a candidate",
    )
    args = parser.parse_args()

    analyzer = TrafficAnalyzer(
        window_seconds=args.window_seconds,
        port_threshold=args.port_threshold,
    )

    def handle_packet(packet: Packet) -> None:
        analyzer.process_packet(packet)
        print(summarize_packet(packet))

    print("Starting packet capture. Press Ctrl+C to stop.")
    try:
        sniff(
            iface=args.interface,
            count=args.count,
            prn=handle_packet,
            store=False,
        )
    except KeyboardInterrupt:
        print("\nPacket capture stopped.")
    finally:
        print_analysis_summary(analyzer)


if __name__ == "__main__":
    main()
