"""Offline tests for Scapy PCAP parsing, synthetic generation, and traffic analysis."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from packet_viz.cli import app as cli_app
from packet_viz.config import AppConfig
from packet_viz.services.analyzer import summarize_packets
from packet_viz.services.capture import CaptureError, analyze_pcap, generate_sample_pcap


def test_generate_sample_and_analyze_exact_counts(tmp_path: Path) -> None:
    """Verify synthetic sample generation and exact protocol/DNS/port-scan metrics."""
    pcap_path = tmp_path / "sample.pcap"
    written = generate_sample_pcap(pcap_path)
    assert written.is_file()

    records = analyze_pcap(written)
    assert len(records) == 42

    summary = summarize_packets(records, config=AppConfig())
    assert summary.total_packets == 42
    assert summary.total_bytes > 0
    assert summary.duration_seconds == pytest.approx(11.75, abs=0.05)

    assert summary.protocol_counts == {
        "TCP": 12,
        "HTTPS": 8,
        "DNS": 6,
        "HTTP": 6,
        "ICMP": 4,
        "UDP": 4,
        "ARP": 2,
    }

    assert summary.dns_queries == {
        "api.example.com": 1,
        "github.com": 1,
        "cdn.cloudflare.net": 1,
    }

    assert len(summary.suspicious_flows) == 1
    scan = summary.suspicious_flows[0]
    assert scan.src_ip == "10.0.0.99"
    assert scan.severity == "high"
    assert scan.syn_count == 12
    assert scan.ack_count == 0
    assert scan.unique_ports == 12
    assert "192.168.1.10" in scan.target_ips
    assert 22 in scan.sample_ports
    assert 3389 in scan.sample_ports

    # Top source IP should be 192.168.1.10 (client) followed by 10.0.0.99 (scanner)
    assert summary.top_src_ips[0].ip == "192.168.1.10"
    assert summary.top_src_ips[1].ip == "10.0.0.99"
    assert summary.top_src_ips[1].packets == 12
    assert len(summary.timeline) == 12
    assert sum(bucket.packets for bucket in summary.timeline) == 42


def test_analyze_missing_file_raises(tmp_path: Path) -> None:
    """Missing PCAP path raises FileNotFoundError."""
    with pytest.raises(FileNotFoundError):
        analyze_pcap(tmp_path / "does_not_exist.pcap")


def test_analyze_corrupt_pcap_raises(tmp_path: Path) -> None:
    """Corrupt PCAP bytes raise CaptureError cleanly."""
    bad_file = tmp_path / "bad.pcap"
    bad_file.write_bytes(b"not-a-valid-pcap-header")
    with pytest.raises(CaptureError):
        analyze_pcap(bad_file)


def test_empty_records_summary() -> None:
    """Summarizing an empty packet list returns zeroed metrics safely."""
    summary = summarize_packets([])
    assert summary.total_packets == 0
    assert summary.total_bytes == 0
    assert summary.protocol_counts == {}
    assert summary.suspicious_flows == []
    assert summary.timeline == []


def test_cli_generate_and_analyze(tmp_path: Path) -> None:
    """Typer CLI generates a sample PCAP and exports PNG charts + JSON report."""
    runner = CliRunner()
    pcap_file = tmp_path / "cli_sample.pcap"
    charts_dir = tmp_path / "charts"
    json_file = tmp_path / "report.json"

    gen_res = runner.invoke(cli_app, ["generate-sample", str(pcap_file)])
    assert gen_res.exit_code == 0, gen_res.output
    assert pcap_file.is_file()

    ana_res = runner.invoke(
        cli_app,
        [
            "analyze",
            str(pcap_file),
            "--out-charts",
            str(charts_dir),
            "--out-json",
            str(json_file),
        ],
    )
    assert ana_res.exit_code == 0, ana_res.output
    assert "Protocol Distribution" in ana_res.output
    assert "10.0.0.99" in ana_res.output
    assert json_file.is_file()
    for kind in ("protocols", "talkers", "ports", "timeline"):
        png = charts_dir / f"{kind}.png"
        assert png.is_file()
        assert png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
