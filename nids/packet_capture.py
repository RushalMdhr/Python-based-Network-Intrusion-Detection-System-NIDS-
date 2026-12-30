"""Small Scapy capture adapter; it never sends or blocks network traffic."""

from collections.abc import Callable
from ipaddress import ip_address
import math
from threading import Event

from scapy.all import conf, get_if_addr, get_if_addr6, sniff
from scapy.packet import Packet


class PacketCapture:
    def __init__(self, interface: str | None = None, count: int = 0) -> None:
        if count < 0:
            raise ValueError("count must be zero or greater")
        self.interface = interface
        self.count = count

    def capture(
        self,
        on_packet: Callable[[Packet], None],
        on_idle: Callable[[], None] | None = None,
        poll_interval: float = 1.0,
        stop_event: Event | None = None,
    ) -> None:
        """Capture packets; optionally call on_idle between timed sniff cycles."""
        if on_idle is None and stop_event is None:
            sniff(
                iface=self.interface,
                count=self.count,
                prn=on_packet,
                store=False,
            )
            return
        if not math.isfinite(poll_interval) or poll_interval <= 0:
            raise ValueError("poll_interval must be a finite number greater than zero")

        captured = 0
        while (
            (self.count == 0 or captured < self.count)
            and (stop_event is None or not stop_event.is_set())
        ):
            remaining = self.count - captured if self.count else 0

            def count_packet(packet: Packet) -> None:
                nonlocal captured
                captured += 1
                on_packet(packet)

            sniff(
                iface=self.interface,
                count=remaining,
                prn=count_packet,
                store=False,
                timeout=poll_interval,
            )
            if on_idle is not None:
                on_idle()


def get_interface_addresses(interface: str | None) -> set[str]:
    selected_interface = interface or conf.iface
    addresses = {get_if_addr(selected_interface), get_if_addr6(selected_interface)}
    return {
        str(ip_address(address))
        for address in addresses
        if address and not ip_address(address).is_unspecified
    }
