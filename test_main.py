import unittest

from scapy.all import ARP, Ether, ICMP, IP, IPv6, TCP, UDP

from main import summarize_packet
from traffic_analysis import TrafficAnalyzer


class SummarizePacketTests(unittest.TestCase):
    def test_summarizes_tcp_addresses_and_ports(self) -> None:
        packet = Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
            sport=54321, dport=443
        )

        self.assertEqual(
            summarize_packet(packet),
            "192.0.2.10 -> 198.51.100.20 | TCP 54321 -> 443",
        )

    def test_summarizes_udp_addresses_and_ports(self) -> None:
        packet = Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / UDP(
            sport=53000, dport=53
        )

        self.assertEqual(
            summarize_packet(packet),
            "192.0.2.10 -> 198.51.100.20 | UDP 53000 -> 53",
        )

    def test_summarizes_arp_addresses(self) -> None:
        packet = Ether() / ARP(psrc="192.0.2.10", pdst="192.0.2.1")

        self.assertEqual(summarize_packet(packet), "192.0.2.10 -> 192.0.2.1 | ARP")

    def test_handles_unrecognized_packets(self) -> None:
        self.assertEqual(summarize_packet(Ether()), "Unrecognized packet")


class TrafficAnalyzerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = TrafficAnalyzer(window_seconds=5, port_threshold=3)

    def test_counts_source_destination_and_protocols(self) -> None:
        packets = [
            Ether()
            / IP(src="192.0.2.10", dst="198.51.100.20")
            / TCP(dport=443),
            Ether()
            / IP(src="192.0.2.10", dst="198.51.100.21")
            / UDP(dport=53),
            Ether() / IP(src="192.0.2.11", dst="198.51.100.20") / ICMP(),
            Ether() / ARP(psrc="192.0.2.12", pdst="192.0.2.1"),
        ]

        for packet in packets:
            self.assertTrue(self.analyzer.process_packet(packet, timestamp=10))

        self.assertEqual(
            self.analyzer.source_packet_counts,
            {"192.0.2.10": 2, "192.0.2.11": 1, "192.0.2.12": 1},
        )
        self.assertEqual(
            self.analyzer.destination_packet_counts,
            {"198.51.100.20": 2, "198.51.100.21": 1, "192.0.2.1": 1},
        )
        self.assertEqual(
            self.analyzer.protocol_counts,
            {"TCP": 1, "UDP": 1, "ICMP": 1, "ARP": 1},
        )

    def test_counts_destination_ports_and_finds_port_threshold(self) -> None:
        source = "192.0.2.10"
        for port in (22, 80, 443, 443):
            packet = Ether() / IP(src=source, dst="198.51.100.20") / TCP(dport=port)
            self.analyzer.process_packet(packet, timestamp=10)

        self.assertEqual(
            self.analyzer.destination_port_counts, {22: 1, 80: 1, 443: 2}
        )
        self.assertEqual(self.analyzer.get_port_scan_candidates(), {source: 3})

    def test_calculates_recent_total_and_per_source_frequency(self) -> None:
        packets = [
            Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(dport=80),
            Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(dport=80),
            Ether() / IP(src="192.0.2.11", dst="198.51.100.20") / UDP(dport=53),
        ]
        for index, packet in enumerate(packets):
            self.analyzer.process_packet(packet, timestamp=10 + index)

        stats = self.analyzer.get_window_stats(now=12)

        self.assertEqual(stats.packet_count, 3)
        self.assertEqual(stats.packets_per_second, 0.6)
        self.assertEqual(stats.packets_by_source, {"192.0.2.10": 2, "192.0.2.11": 1})
        self.assertEqual(
            stats.packets_per_second_by_source,
            {"192.0.2.10": 0.4, "192.0.2.11": 0.2},
        )

    def test_expires_packets_outside_the_sliding_window(self) -> None:
        old_packet = Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
            dport=80
        )
        recent_packet = Ether() / IPv6(
            src="2001:db8::1", dst="2001:db8::2"
        ) / UDP(dport=53)
        self.analyzer.process_packet(old_packet, timestamp=10)
        self.analyzer.process_packet(recent_packet, timestamp=14)

        stats = self.analyzer.get_window_stats(now=15)

        self.assertEqual(stats.packet_count, 1)
        self.assertEqual(stats.packets_by_source, {"2001:db8::1": 1})
        self.assertEqual(self.analyzer.source_packet_counts["192.0.2.10"], 1)

    def test_counts_other_ip_packets_for_addresses_and_frequency(self) -> None:
        packet = Ether() / IP(
            src="192.0.2.10", dst="198.51.100.20", proto=47
        )

        self.assertTrue(self.analyzer.process_packet(packet, timestamp=10))

        self.assertEqual(self.analyzer.source_packet_counts["192.0.2.10"], 1)
        self.assertEqual(self.analyzer.destination_packet_counts["198.51.100.20"], 1)
        self.assertEqual(
            dict(self.analyzer.protocol_counts),
            {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0},
        )
        self.assertEqual(self.analyzer.get_window_stats(now=10).packet_count, 1)

    def test_ignores_unrecognized_packets_and_validates_options(self) -> None:
        self.assertFalse(self.analyzer.process_packet(Ether(), timestamp=10))
        self.assertEqual(self.analyzer.source_packet_counts, {})
        with self.assertRaises(ValueError):
            TrafficAnalyzer(window_seconds=0)
        with self.assertRaises(ValueError):
            TrafficAnalyzer(window_seconds=float("nan"))
        with self.assertRaises(ValueError):
            TrafficAnalyzer(port_threshold=0)
        with self.assertRaises(ValueError):
            self.analyzer.process_packet(Ether() / IP(), timestamp=float("inf"))


if __name__ == "__main__":
    unittest.main()
