"""Streamlit dashboard for passive NIDS monitoring."""

from collections.abc import Mapping
import logging
import os
from pathlib import Path

import streamlit as st
from scapy.all import get_if_list
from scapy.error import Scapy_Exception

from dashboard.charts import (
    direction_chart,
    endpoint_chart,
    protocol_chart,
    traffic_history_chart,
)
from dashboard.components import render_alerts, render_status
from dashboard.monitoring import MonitoringService
from nids.config import DetectionConfig


st.set_page_config(
    page_title="NIDS | Network Monitor",
    page_icon="N",
    layout="wide",
    initial_sidebar_state="expanded",
)


_CUSTOM_CSS = """
<style>
.stApp {
    background:
      radial-gradient(ellipse at 12% 0%, rgba(24, 74, 97, .22), transparent 35%),
      #0b1220;
}
.block-container { padding-top: 1.4rem; padding-bottom: 2.5rem; }
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #101a2b 0%, #0d1625 100%);
    border-right: 1px solid #22324a;
}
[data-testid="stMetric"] {
    background: #121c2e;
    border: 1px solid #22324a;
    border-radius: 12px;
    padding: 16px 18px;
}
[data-testid="stMetricLabel"] { color: #91a0b5; }
[data-testid="stMetricValue"] { color: #e5edf7; }
.monitor-status {
    align-items: center;
    background: #121c2e;
    border: 1px solid #22324a;
    border-radius: 10px;
    color: #d8e2f0;
    display: flex;
    gap: 10px;
    margin: 8px 0 20px;
    padding: 11px 14px;
}
.status-indicator {
    border-radius: 50%;
    box-shadow: 0 0 10px currentColor;
    display: inline-block;
    height: 9px;
    width: 9px;
}
.status-divider { color: #53627a; }
.alert-reason { font-weight: 600; }
div[data-testid="stExpander"] {
    background: rgba(18, 28, 46, .66);
    border: 1px solid #22324a;
    border-radius: 10px;
}
h1, h2, h3 { letter-spacing: -.02em; }
</style>
"""
st.markdown(_CUSTOM_CSS, unsafe_allow_html=True)


def _load_config() -> DetectionConfig:
    configured_path = os.environ.get("NIDS_CONFIG")
    if configured_path:
        return DetectionConfig.from_file(configured_path)
    default_path = Path("nids-config.json")
    return DetectionConfig.from_file(default_path) if default_path.is_file() else DetectionConfig()


@st.cache_resource
def _get_monitoring_service() -> MonitoringService:
    return MonitoringService(_load_config())


def _as_mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _count_rows(counts: Mapping[str, object]) -> list[dict[str, object]]:
    return [
        {"IP address": address, "Packets": count}
        for address, count in sorted(
            counts.items(),
            key=lambda item: int(item[1]) if isinstance(item[1], int) else 0,
            reverse=True,
        )
    ]


@st.fragment(run_every="2s")
def _render_dashboard(service: MonitoringService) -> None:
    try:
        data = service.get_data()
    except Exception as error:
        logging.getLogger("nids.dashboard").exception(
            "Unable to load dashboard data"
        )
        st.error(f"Could not load monitoring data: {error}")
        return

    status = str(data.get("status", "stopped"))
    interface = data.get("interface")
    error = data.get("error")
    render_status(
        status,
        str(interface) if interface is not None else None,
        str(error) if error is not None else None,
    )
    traffic = _as_mapping(data.get("traffic"))
    window = _as_mapping(data.get("window_stats"))
    alerts = data.get("alerts")
    alert_rows = alerts if isinstance(alerts, list) else []
    history = data.get("history")
    history_rows = history if isinstance(history, list) else []

    columns = st.columns(4)
    columns[0].metric("Packets observed", f"{int(traffic.get('packet_count', 0)):,}")
    columns[1].metric(
        "Live packet rate",
        f"{float(window.get('packets_per_second', 0.0)):.2f} / sec",
    )
    columns[2].metric(
        "Packets in window", f"{int(window.get('packet_count', 0)):,}"
    )
    columns[3].metric("Recent alerts", str(len(alert_rows)))

    overview, alerts_tab, scans_tab, syn_tab, arp_tab, history_tab = st.tabs(
        [
            "Overview",
            "All alerts",
            "Port scans",
            "SYN-flood indicators",
            "ARP changes",
            "History",
        ]
    )
    protocol_counts = _as_mapping(traffic.get("protocol_counts"))
    direction_counts = _as_mapping(traffic.get("direction_counts"))
    sources = _as_mapping(traffic.get("packets_by_source"))
    destinations = _as_mapping(traffic.get("destination_packet_counts"))

    with overview:
        protocol_column, direction_column = st.columns(2)
        with protocol_column:
            st.plotly_chart(
                protocol_chart(protocol_counts),
                width="stretch",
                key="protocol_chart",
            )
        with direction_column:
            st.plotly_chart(
                direction_chart(direction_counts),
                width="stretch",
                key="direction_chart",
            )
        st.plotly_chart(
            endpoint_chart(sources, destinations),
            width="stretch",
            key="endpoint_chart",
        )
        source_column, destination_column = st.columns(2)
        with source_column:
            st.subheader("Source IP addresses")
            rows = _count_rows(sources)
            st.dataframe(rows, hide_index=True, width="stretch")
        with destination_column:
            st.subheader("Destination IP addresses")
            rows = _count_rows(destinations)
            st.dataframe(rows, hide_index=True, width="stretch")
        render_alerts(
            alert_rows[:8],
            title="Latest security alerts",
            empty_message="No alerts recorded. Detection remains active during capture.",
        )

    with alerts_tab:
        render_alerts(alert_rows, title="Historical security alerts")

    with scans_tab:
        render_alerts(
            [alert for alert in alert_rows if alert.get("rule") == "port_scan"],
            title="Port-scan detections",
            empty_message="No port-scan alerts in stored history.",
        )

    with syn_tab:
        render_alerts(
            [
                alert
                for alert in alert_rows
                if alert.get("rule") == "syn_flood_indicator"
            ],
            title="SYN-flood indicators",
            empty_message="No SYN-flood indicators in stored history.",
        )

    with arp_tab:
        render_alerts(
            [alert for alert in alert_rows if alert.get("rule") == "arp_mapping_change"],
            title="ARP mapping changes",
            empty_message="No ARP mapping-change alerts in stored history.",
        )

    with history_tab:
        st.plotly_chart(
            traffic_history_chart(history_rows),
            width="stretch",
            key="traffic_history_chart",
        )
        if history_rows:
            st.dataframe(history_rows, hide_index=True, width="stretch")
        else:
            st.info("Traffic history will be recorded while monitoring is active.")


st.title("Network Intrusion Detection")
st.caption("Passive traffic monitoring | Detection alerts require investigation")

try:
    monitor = _get_monitoring_service()
except Exception as error:
    logging.getLogger("nids.dashboard").exception(
        "Could not initialize dashboard monitoring service"
    )
    st.error(f"Dashboard initialization failed: {error}")
    st.stop()

with st.sidebar:
    st.header("Monitor controls")
    try:
        interfaces = get_if_list()
        interface_error = None
    except Scapy_Exception as error:
        interfaces = []
        interface_error = str(error)

    if interface_error:
        st.error(f"Could not list network interfaces: {interface_error}")
    elif not interfaces:
        st.warning(
            "No capture interfaces were found. Check the Scapy/Npcap setup and permissions."
        )
    choices = ["Scapy default"] + interfaces
    selected_interface = st.selectbox(
        "Capture interface",
        choices,
        help="Capture only on a network interface you are authorized to monitor.",
        disabled=not interfaces,
    )
    capture_interface = (
        None if selected_interface == "Scapy default" else selected_interface
    )

    try:
        current_data = monitor.get_data(alert_limit=1, history_limit=1)
        monitor_status = str(current_data["status"])
        status_unavailable = False
    except Exception as error:
        logging.getLogger("nids.dashboard").exception(
            "Unable to read dashboard monitor status"
        )
        st.error(f"Could not read monitoring status: {error}")
        monitor_status = "error"
        status_unavailable = True
    active = monitor_status in {"starting", "running", "stopping"}
    if st.button(
        "Start monitoring",
        type="primary",
        width="stretch",
        disabled=active or not interfaces or status_unavailable,
    ):
        if not monitor.start(capture_interface):
            st.warning("A capture worker is already active.")
        st.rerun()

    if st.button(
        "Stop monitoring",
        width="stretch",
        disabled=not active,
    ):
        if not monitor.stop():
            st.warning("Stop requested; waiting for the capture worker to exit.")
        st.rerun()

    st.divider()
    st.caption("Status and packet statistics refresh every two seconds.")
    st.caption(
        "Capture is passive. No packets are blocked or modified."
    )

_render_dashboard(monitor)
