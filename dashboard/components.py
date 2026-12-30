"""Reusable Streamlit status and alert views."""

from collections.abc import Mapping, Sequence
import html

import streamlit as st


_SEVERITY_COLORS = {
    "high": "#ff647c",
    "medium": "#f4bd50",
    "low": "#55d6b4",
}


def render_status(status: str, interface: str | None, error: str | None) -> None:
    color = "#55d6b4" if status == "running" else "#f4bd50"
    if status == "error":
        color = "#ff647c"
    label = html.escape(status.upper())
    interface_label = html.escape(interface or "Default interface")
    st.markdown(
        f"""
        <div class="monitor-status">
          <span class="status-indicator" style="background:{color}"></span>
          <strong>{label}</strong>
          <span class="status-divider">/</span>
          <span>{interface_label}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if error:
        st.error(f"Capture worker error: {error}")


def render_alerts(
    alerts: Sequence[Mapping[str, object]],
    *,
    title: str,
    empty_message: str = "No matching alerts have been recorded.",
) -> None:
    st.subheader(title)
    if not alerts:
        st.info(empty_message)
        return

    for index, alert in enumerate(alerts):
        severity = str(alert.get("severity", "unknown")).lower()
        color = _SEVERITY_COLORS.get(severity, "#91a0b5")
        rule = str(alert.get("rule", "unknown_rule"))
        timestamp = str(alert.get("timestamp", ""))
        source = str(alert.get("source_ip", "unknown"))
        destination = str(alert.get("destination_ip", "unknown"))
        with st.expander(
            f"{severity.upper()} | {timestamp} | {rule} | "
            f"{source} -> {destination}",
            expanded=index == 0,
        ):
            st.markdown(
                f'<span class="alert-reason" style="color:{color}">'
                f"{html.escape(str(alert.get('message', 'No reason provided.')))}"
                "</span>",
                unsafe_allow_html=True,
            )
            detected_ports = alert.get("detected_ports") or []
            if detected_ports:
                st.write("Detected destination ports:", detected_ports)
            st.caption(
                f"Source: {source}  |  Destination: {destination}  |  "
                f"Rule: {rule}  |  Timestamp: {timestamp}"
            )
            st.json(alert.get("details") or {})
