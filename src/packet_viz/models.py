"""Typed data models for parsed packets, traffic summaries, and anomalies."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class PacketRecord:
    """Normalized representation of a single parsed network packet."""

    timestamp: float
    src_ip: str | None
    dst_ip: str | None
    protocol: str
    length: int
    src_port: int | None = None
    dst_port: int | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
    dns_query: str | None = None
    tcp_flags: list[str] = field(default_factory=list)
    info: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize packet record to a JSON-friendly dictionary."""
        return asdict(self)


@dataclass(slots=True)
class TalkerStat:
    """Packet and byte volume aggregated for an IP address."""

    ip: str
    packets: int
    bytes: int


@dataclass(slots=True)
class PortStat:
    """Packet and byte volume aggregated for a destination port."""

    port: int
    service: str
    packets: int
    bytes: int


@dataclass(slots=True)
class TimelineBucket:
    """Traffic volume bucketed over a time slice of the capture."""

    index: int
    label: str
    timestamp: float
    packets: int
    bytes: int


@dataclass(slots=True)
class SuspiciousFlow:
    """Heuristic anomaly finding detected within captured traffic."""

    src_ip: str
    reason: str
    severity: str
    syn_count: int
    ack_count: int
    unique_ports: int
    target_ips: list[str] = field(default_factory=list)
    sample_ports: list[int] = field(default_factory=list)


@dataclass(slots=True)
class TrafficSummary:
    """Complete aggregated metrics and anomalies for a packet capture."""

    total_packets: int
    total_bytes: int
    duration_seconds: float
    start_time: float | None
    end_time: float | None
    protocol_counts: dict[str, int]
    protocol_bytes: dict[str, int]
    top_src_ips: list[TalkerStat]
    top_dst_ips: list[TalkerStat]
    top_dst_ports: list[PortStat]
    dns_queries: dict[str, int]
    timeline: list[TimelineBucket]
    suspicious_flows: list[SuspiciousFlow]

    def to_dict(self) -> dict[str, Any]:
        """Serialize traffic summary to a JSON-friendly dictionary."""
        return asdict(self)
