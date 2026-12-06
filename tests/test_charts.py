"""Tests for headless dark-mode Matplotlib PNG chart rendering."""

from __future__ import annotations

from pathlib import Path

from packet_viz.services.analyzer import summarize_packets
from packet_viz.services.capture import analyze_pcap, generate_sample_pcap
from packet_viz.services.charts import (
    CHART_KINDS,
    render_all_charts,
    render_protocol_donut,
    render_timeline,
    render_top_ports,
    render_top_talkers,
)

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def test_render_all_charts_valid_png_headers(tmp_path: Path) -> None:
    """Each chart renderer produces non-empty valid PNG bytes."""
    pcap_path = generate_sample_pcap(tmp_path / "charts_sample.pcap")
    summary = summarize_packets(analyze_pcap(pcap_path))

    charts = render_all_charts(summary)
    assert tuple(charts.keys()) == CHART_KINDS
    for kind, png_bytes in charts.items():
        assert isinstance(png_bytes, bytes), kind
        assert png_bytes.startswith(PNG_SIGNATURE), f"{kind} missing PNG header"
        assert len(png_bytes) > 5_000, f"{kind} PNG unexpectedly small"


def test_render_empty_summary_charts() -> None:
    """Chart renderers gracefully render dark-mode placeholder PNGs on empty data."""
    empty_summary = summarize_packets([])
    for fn in (render_protocol_donut, render_top_talkers, render_top_ports, render_timeline):
        png_bytes = fn(empty_summary)
        assert png_bytes.startswith(PNG_SIGNATURE)
        assert len(png_bytes) > 1_000
