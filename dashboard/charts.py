"""Plotly figures for live traffic and persisted monitoring history."""

from collections.abc import Mapping, Sequence

import plotly.graph_objects as go


_COLORS = ["#39d6b4", "#5b8cff", "#f6b84a", "#bd82ff", "#ff6b7a"]


def _layout(figure: go.Figure, title: str) -> go.Figure:
    figure.update_layout(
        title=title,
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#d8e2f0", "family": "Inter, sans-serif"},
        margin={"l": 12, "r": 12, "t": 48, "b": 12},
        legend={"orientation": "h", "y": -0.2},
    )
    return figure


def protocol_chart(counts: Mapping[str, int]) -> go.Figure:
    values = [(name, count) for name, count in counts.items() if count > 0]
    figure = go.Figure()
    if values:
        figure.add_trace(
            go.Pie(
                labels=[name for name, _ in values],
                values=[count for _, count in values],
                hole=0.62,
                marker={"colors": _COLORS},
                textinfo="label+percent",
            )
        )
    else:
        figure.add_annotation(
            text="Waiting for packets",
            x=0.5,
            y=0.5,
            showarrow=False,
            font={"color": "#91a0b5"},
        )
    return _layout(figure, "Protocols")


def direction_chart(counts: Mapping[str, int]) -> go.Figure:
    labels = list(counts)
    figure = go.Figure(
        go.Bar(
            x=labels,
            y=[counts[label] for label in labels],
            marker_color=_COLORS[: len(labels)],
            hovertemplate="%{x}: %{y} packets<extra></extra>",
        )
    )
    figure.update_yaxes(title_text="Packets", rangemode="tozero", gridcolor="#26344a")
    return _layout(figure, "Traffic direction")


def endpoint_chart(
    sources: Mapping[str, int], destinations: Mapping[str, int], limit: int = 6
) -> go.Figure:
    source_rows = sorted(sources.items(), key=lambda row: row[1], reverse=True)[:limit]
    destination_rows = sorted(
        destinations.items(), key=lambda row: row[1], reverse=True
    )[:limit]
    labels = [row[0] for row in source_rows] + [
        row[0] for row in destination_rows
    ]
    values = [row[1] for row in source_rows] + [row[1] for row in destination_rows]
    groups = ["Source"] * len(source_rows) + ["Destination"] * len(destination_rows)
    figure = go.Figure()
    if labels:
        for group, color in (("Source", _COLORS[0]), ("Destination", _COLORS[1])):
            selected = [
                (label, value)
                for label, value, row_group in zip(labels, values, groups)
                if row_group == group
            ]
            figure.add_trace(
                go.Bar(
                    x=[value for _, value in selected],
                    y=[label for label, _ in selected],
                    name=group,
                    orientation="h",
                    marker_color=color,
                )
            )
    else:
        figure.add_annotation(
            text="No endpoint data yet",
            x=0.5,
            y=0.5,
            showarrow=False,
            font={"color": "#91a0b5"},
        )
    figure.update_layout(barmode="group")
    figure.update_xaxes(title_text="Packets", rangemode="tozero", gridcolor="#26344a")
    return _layout(figure, "Top endpoints")


def traffic_history_chart(records: Sequence[Mapping[str, object]]) -> go.Figure:
    ordered = list(reversed(records))
    figure = go.Figure()
    if ordered:
        figure.add_trace(
            go.Scatter(
                x=[record["timestamp"] for record in ordered],
                y=[record["packets_per_second"] for record in ordered],
                mode="lines+markers",
                name="Packets per second",
                line={"color": _COLORS[0], "width": 3},
                marker={"size": 6},
                hovertemplate="%{x}<br>%{y:.2f} packets/s<extra></extra>",
            )
        )
        figure.update_yaxes(
            title_text="Packets per second", rangemode="tozero", gridcolor="#26344a"
        )
    else:
        figure.add_annotation(
            text="Traffic history will appear after monitoring starts",
            x=0.5,
            y=0.5,
            showarrow=False,
            font={"color": "#91a0b5"},
        )
    return _layout(figure, "Historical traffic rate")
