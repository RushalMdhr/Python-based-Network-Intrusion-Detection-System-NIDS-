"""Backward-compatible imports for the original traffic-analysis module."""

from nids.detection_rules import PortScanDetector
from nids.models import PacketDetails, SecurityAlert, TrafficWindowStats
from nids.traffic_analysis import TrafficAnalyzer

__all__ = [
    "PacketDetails",
    "PortScanDetector",
    "SecurityAlert",
    "TrafficAnalyzer",
    "TrafficWindowStats",
]
