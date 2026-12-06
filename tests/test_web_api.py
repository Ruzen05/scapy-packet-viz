"""Tests for FastAPI web endpoints and PCAP upload workflow."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from packet_viz.services.capture import generate_sample_pcap
from packet_viz.services.charts import CHART_KINDS
from packet_viz.web import create_app

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def test_health_and_dashboard_html() -> None:
    """GET / and GET /health return valid initial responses."""
    client = TestClient(create_app())

    health_res = client.get("/health")
    assert health_res.status_code == 200
    assert health_res.json()["status"] == "ok"
    assert health_res.json()["has_analysis"] is False

    index_res = client.get("/")
    assert index_res.status_code == 200
    assert "Packet Capture Visualizer" in index_res.text

    # Before any capture is uploaded, chart endpoints return 404
    missing_chart = client.get("/api/chart/protocols.png")
    assert missing_chart.status_code == 404


def test_upload_pcap_analyze_and_fetch_charts(tmp_path: Path) -> None:
    """POST /api/analyze processes an uploaded PCAP and populates chart PNG endpoints."""
    client = TestClient(create_app())
    sample_pcap = generate_sample_pcap(tmp_path / "upload_test.pcap")

    with sample_pcap.open("rb") as fh:
        res = client.post(
            "/api/analyze",
            files={"file": ("upload_test.pcap", fh, "application/vnd.tcpdump.pcap")},
        )

    assert res.status_code == 200, res.text
    payload = res.json()
    assert payload["filename"] == "upload_test.pcap"
    summary = payload["summary"]
    assert summary["total_packets"] == 42
    assert summary["protocol_counts"]["TCP"] == 12
    assert len(summary["suspicious_flows"]) == 1
    assert summary["suspicious_flows"][0]["src_ip"] == "10.0.0.99"

    for kind in CHART_KINDS:
        chart_res = client.get(f"/api/chart/{kind}.png")
        assert chart_res.status_code == 200
        assert chart_res.headers["content-type"] == "image/png"
        assert chart_res.content.startswith(PNG_SIGNATURE)

    bad_kind = client.get("/api/chart/unknown.png")
    assert bad_kind.status_code == 404


def test_upload_rejects_invalid_extension() -> None:
    """POST /api/analyze rejects non-PCAP extensions with HTTP 400."""
    client = TestClient(create_app())
    res = client.post(
        "/api/analyze",
        files={"file": ("notes.txt", b"hello world", "text/plain")},
    )
    assert res.status_code == 400


def test_sample_endpoint_populates_dashboard() -> None:
    """POST /api/sample synthesizes and analyzes a sample capture in one step."""
    client = TestClient(create_app())
    res = client.post("/api/sample")
    assert res.status_code == 200
    assert res.json()["summary"]["total_packets"] == 42

    health_res = client.get("/health")
    assert health_res.json()["has_analysis"] is True
