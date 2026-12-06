"""Headless dark-mode Matplotlib PNG chart renderers returning raw PNG bytes."""

from __future__ import annotations

import io
from collections.abc import Callable

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.axes import Axes  # noqa: E402
from matplotlib.figure import Figure  # noqa: E402

from packet_viz.models import TrafficSummary  # noqa: E402

CHART_KINDS: tuple[str, ...] = ("protocols", "talkers", "ports", "timeline")

_BG_CANVAS = "#0b1120"
_BG_AXES = "#111827"
_GRID_COLOR = "#1f2937"
_TEXT_PRIMARY = "#f1f5f9"
_TEXT_MUTED = "#94a3b8"
_PALETTE = [
    "#38bdf8",  # cyan
    "#818cf8",  # indigo
    "#34d399",  # emerald
    "#fbbf24",  # amber
    "#f87171",  # rose
    "#a78bfa",  # violet
    "#2dd4bf",  # teal
    "#fb923c",  # orange
]


def _new_dark_figure(figsize: tuple[float, float] = (7.2, 4.4)) -> tuple[Figure, Axes]:
    """Create a dark-themed Matplotlib figure and styled axes."""
    fig, ax = plt.subplots(figsize=figsize, dpi=140)
    fig.patch.set_facecolor(_BG_CANVAS)
    ax.set_facecolor(_BG_AXES)
    ax.tick_params(colors=_TEXT_MUTED, labelsize=9)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color("#334155")
    return fig, ax


def _fig_to_png_bytes(fig: Figure) -> bytes:
    """Serialize a Matplotlib figure to PNG bytes and close it cleanly."""
    buf = io.BytesIO()
    try:
        fig.tight_layout(pad=1.4)
        fig.savefig(buf, format="png", facecolor=fig.get_facecolor(), edgecolor="none")
        buf.seek(0)
        return buf.getvalue()
    finally:
        plt.close(fig)


def _render_empty_state(title: str, message: str) -> bytes:
    """Render a clean dark-mode placeholder chart when no data is present."""
    fig, ax = _new_dark_figure()
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ("bottom", "left"):
        ax.spines[spine].set_visible(False)
    ax.set_title(title, color=_TEXT_PRIMARY, fontsize=13, fontweight="bold", pad=12)
    ax.text(
        0.5,
        0.5,
        message,
        ha="center",
        va="center",
        color=_TEXT_MUTED,
        fontsize=11,
        transform=ax.transAxes,
    )
    return _fig_to_png_bytes(fig)


def render_protocol_donut(summary: TrafficSummary) -> bytes:
    """Render a dark-mode protocol distribution donut chart as PNG bytes."""
    if not summary.protocol_counts:
        return _render_empty_state("Protocol Breakdown", "No packets to display")

    labels = list(summary.protocol_counts.keys())
    counts = list(summary.protocol_counts.values())
    colors = [_PALETTE[i % len(_PALETTE)] for i in range(len(labels))]

    fig, ax = _new_dark_figure((7.0, 4.6))
    ax.set_facecolor(_BG_CANVAS)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_visible(False)

    wedges, _texts, autotexts = ax.pie(
        counts,
        labels=None,
        colors=colors,
        autopct=lambda pct: f"{pct:.1f}%" if pct >= 4 else "",
        pctdistance=0.78,
        startangle=140,
        wedgeprops={"width": 0.42, "edgecolor": _BG_CANVAS, "linewidth": 2},
    )
    for txt in autotexts:
        txt.set_color(_BG_CANVAS)
        txt.set_fontsize(8.5)
        txt.set_fontweight("bold")

    ax.text(
        0,
        0.04,
        f"{summary.total_packets}",
        ha="center",
        va="center",
        color=_TEXT_PRIMARY,
        fontsize=18,
        fontweight="bold",
    )
    ax.text(
        0,
        -0.16,
        "packets",
        ha="center",
        va="center",
        color=_TEXT_MUTED,
        fontsize=9,
    )

    legend_labels = [f"{lbl} ({cnt})" for lbl, cnt in zip(labels, counts, strict=True)]
    legend = ax.legend(
        wedges,
        legend_labels,
        title="Protocols",
        loc="center left",
        bbox_to_anchor=(0.95, 0.5),
        frameon=False,
        labelcolor=_TEXT_PRIMARY,
        fontsize=9,
    )
    legend.get_title().set_color(_TEXT_MUTED)
    legend.get_title().set_fontsize(9)
    ax.set_title("Protocol Breakdown", color=_TEXT_PRIMARY, fontsize=13, fontweight="bold", pad=12)
    return _fig_to_png_bytes(fig)


def render_top_talkers(summary: TrafficSummary) -> bytes:
    """Render a horizontal bar chart of top source IPs by packet count."""
    talkers = summary.top_src_ips[:8]
    if not talkers:
        return _render_empty_state("Top Source IPs", "No IP traffic found")

    ips = [t.ip for t in reversed(talkers)]
    counts = [t.packets for t in reversed(talkers)]
    byte_vals = [t.bytes for t in reversed(talkers)]

    fig, ax = _new_dark_figure()
    bars = ax.barh(ips, counts, color="#38bdf8", height=0.58, edgecolor="none")
    ax.grid(axis="x", color=_GRID_COLOR, linestyle="--", linewidth=0.7, alpha=0.8)
    ax.set_axisbelow(True)
    ax.set_xlabel("Packets", color=_TEXT_MUTED, fontsize=10)
    ax.set_title("Top Source IPs (Talkers)", color=_TEXT_PRIMARY, fontsize=13, fontweight="bold")

    max_count = max(counts) if counts else 1
    ax.set_xlim(0, max_count * 1.24)
    for bar, b_val in zip(bars, byte_vals, strict=True):
        width = bar.get_width()
        ax.text(
            width + max_count * 0.02,
            bar.get_y() + bar.get_height() / 2,
            f"{int(width)} ({b_val:,} B)",
            va="center",
            color=_TEXT_PRIMARY,
            fontsize=8.5,
        )

    return _fig_to_png_bytes(fig)


def render_top_ports(summary: TrafficSummary) -> bytes:
    """Render a horizontal bar chart of top destination ports."""
    ports = summary.top_dst_ports[:8]
    if not ports:
        return _render_empty_state("Top Destination Ports", "No TCP/UDP port traffic found")

    labels = [f"{p.port} ({p.service})" for p in reversed(ports)]
    counts = [p.packets for p in reversed(ports)]

    fig, ax = _new_dark_figure()
    bars = ax.barh(labels, counts, color="#818cf8", height=0.58, edgecolor="none")
    ax.grid(axis="x", color=_GRID_COLOR, linestyle="--", linewidth=0.7, alpha=0.8)
    ax.set_axisbelow(True)
    ax.set_xlabel("Packets", color=_TEXT_MUTED, fontsize=10)
    ax.set_title("Top Destination Ports", color=_TEXT_PRIMARY, fontsize=13, fontweight="bold")

    max_count = max(counts) if counts else 1
    ax.set_xlim(0, max_count * 1.18)
    for bar in bars:
        width = bar.get_width()
        ax.text(
            width + max_count * 0.02,
            bar.get_y() + bar.get_height() / 2,
            f"{int(width)}",
            va="center",
            color=_TEXT_PRIMARY,
            fontsize=8.5,
        )

    return _fig_to_png_bytes(fig)


def render_timeline(summary: TrafficSummary) -> bytes:
    """Render a packet-rate timeline area/line chart across capture buckets."""
    buckets = summary.timeline
    if not buckets:
        return _render_empty_state("Packet Rate Timeline", "No timed packets found")

    x = [b.label for b in buckets]
    y = [b.packets for b in buckets]

    fig, ax = _new_dark_figure()
    ax.plot(x, y, color="#34d399", marker="o", linewidth=2.2, markersize=5)
    ax.fill_between(range(len(x)), y, color="#34d399", alpha=0.18)
    ax.grid(axis="y", color=_GRID_COLOR, linestyle="--", linewidth=0.7, alpha=0.8)
    ax.set_axisbelow(True)
    ax.set_ylabel("Packets / Bucket", color=_TEXT_MUTED, fontsize=10)
    ax.set_xlabel("Elapsed Capture Time", color=_TEXT_MUTED, fontsize=10)
    ax.set_title("Packet Timeline", color=_TEXT_PRIMARY, fontsize=13, fontweight="bold")
    ax.set_ylim(0, max(y) * 1.2 + 1)
    if len(x) > 6:
        plt.setp(ax.get_xticklabels(), rotation=30, ha="right")

    return _fig_to_png_bytes(fig)


_RENDERERS: dict[str, Callable[[TrafficSummary], bytes]] = {
    "protocols": render_protocol_donut,
    "talkers": render_top_talkers,
    "ports": render_top_ports,
    "timeline": render_timeline,
}


def render_all_charts(summary: TrafficSummary) -> dict[str, bytes]:
    """Render all four dashboard charts and return a mapping of kind -> PNG bytes."""
    return {kind: renderer(summary) for kind, renderer in _RENDERERS.items()}
