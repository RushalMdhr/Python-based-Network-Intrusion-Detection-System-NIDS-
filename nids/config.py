"""Validated detection settings and JSON configuration loading."""

from dataclasses import dataclass
import ipaddress
import json
import math
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class DetectionConfig:
    window_seconds: float = 10.0
    port_scan_threshold: int = 10
    syn_flood_threshold: int = 100
    syn_incomplete_ratio_threshold: float = 0.5
    syn_handshake_timeout: float = 3.0
    suspicious_packet_threshold: int = 1000
    arp_mapping_ttl: float = 300.0
    database_path: str = "nids.db"
    local_ips: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in (
            "window_seconds",
            "syn_incomplete_ratio_threshold",
            "syn_handshake_timeout",
            "arp_mapping_ttl",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a finite number greater than zero")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a finite number greater than zero")
        if self.syn_incomplete_ratio_threshold > 1:
            raise ValueError("syn_incomplete_ratio_threshold must be at most 1")

        for name in (
            "port_scan_threshold",
            "syn_flood_threshold",
            "suspicious_packet_threshold",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")

        if not isinstance(self.database_path, str) or not self.database_path.strip():
            raise ValueError("database_path must be a non-empty path")
        if not isinstance(self.local_ips, (tuple, list)):
            raise ValueError("local_ips must be a list of IP addresses")

        normalized_ips = tuple(
            dict.fromkeys(str(ipaddress.ip_address(address)) for address in self.local_ips)
        )
        object.__setattr__(self, "local_ips", normalized_ips)
        object.__setattr__(self, "window_seconds", float(self.window_seconds))
        object.__setattr__(
            self,
            "syn_incomplete_ratio_threshold",
            float(self.syn_incomplete_ratio_threshold),
        )
        object.__setattr__(
            self, "syn_handshake_timeout", float(self.syn_handshake_timeout)
        )
        object.__setattr__(self, "arp_mapping_ttl", float(self.arp_mapping_ttl))

    @classmethod
    def from_file(cls, path: str | Path) -> "DetectionConfig":
        """Load and validate settings from a JSON object."""
        with Path(path).open(encoding="utf-8") as config_file:
            values: Any = json.load(config_file)
        if not isinstance(values, dict):
            raise ValueError("configuration must be a JSON object")

        allowed_fields = set(cls.__dataclass_fields__)
        unknown_fields = set(values) - allowed_fields
        if unknown_fields:
            names = ", ".join(sorted(unknown_fields))
            raise ValueError(f"unknown configuration setting(s): {names}")
        if "local_ips" in values and not isinstance(values["local_ips"], list):
            raise ValueError("local_ips in JSON configuration must be a list")
        if "local_ips" in values:
            values["local_ips"] = tuple(values["local_ips"])
        return cls(**values)
