"""Traffic statistics aggregation and heuristic anomaly detection."""

from __future__ import annotations

from collections import Counter, defaultdict

from packet_viz.config import AppConfig
from packet_viz.models import (
    PacketRecord,
    PortStat,
    SuspiciousFlow,
    TalkerStat,
    TimelineBucket,
    TrafficSummary,
)

COMMON_SERVICES: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-TLS",
    993: "IMAPS",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def _service_name(port: int) -> str:
    """Resolve a destination port to a common service label."""
    return COMMON_SERVICES.get(port, f"Port {port}")


def _build_timeline(
    records: list[PacketRecord],
    start_time: float,
    end_time: float,
    bucket_count: int,
) -> list[TimelineBucket]:
    """Group packet counts and byte volumes into equal-width time buckets."""
    if not records:
        return []

    duration = max(end_time - start_time, 0.0)
    effective_buckets = max(1, bucket_count)

    if duration == 0.0:
        total_bytes = sum(r.length for r in records)
        return [
            TimelineBucket(
                index=0,
                label="+0.0s",
                timestamp=start_time,
                packets=len(records),
                bytes=total_bytes,
            )
        ]

    step = duration / effective_buckets
    pkt_counts = [0] * effective_buckets
    byte_counts = [0] * effective_buckets

    for rec in records:
        idx = int((rec.timestamp - start_time) / step)
        if idx >= effective_buckets:
            idx = effective_buckets - 1
        elif idx < 0:
            idx = 0
        pkt_counts[idx] += 1
        byte_counts[idx] += rec.length

    return [
        TimelineBucket(
            index=i,
            label=f"+{i * step:.1f}s",
            timestamp=start_time + i * step,
            packets=pkt_counts[i],
            bytes=byte_counts[i],
        )
        for i in range(effective_buckets)
    ]


def _detect_suspicious_flows(
    records: list[PacketRecord],
    config: AppConfig,
) -> list[SuspiciousFlow]:
    """Identify potential port scans, SYN bursts, and excessive TCP RST activity."""
    stats: dict[str, dict[str, object]] = defaultdict(
        lambda: {
            "syn_only": 0,
            "ack": 0,
            "rst": 0,
            "ports": set(),
            "targets": set(),
        }
    )

    for rec in records:
        if not rec.src_ip or not rec.tcp_flags:
            continue
        entry = stats[rec.src_ip]
        flags = set(rec.tcp_flags)
        if "SYN" in flags and "ACK" not in flags:
            entry["syn_only"] = int(entry["syn_only"]) + 1  # type: ignore[arg-type]
            if rec.dst_port is not None:
                entry["ports"].add(rec.dst_port)  # type: ignore[attr-defined]
            if rec.dst_ip:
                entry["targets"].add(rec.dst_ip)  # type: ignore[attr-defined]
        if "ACK" in flags:
            entry["ack"] = int(entry["ack"]) + 1  # type: ignore[arg-type]
        if "RST" in flags:
            entry["rst"] = int(entry["rst"]) + 1  # type: ignore[arg-type]

    findings: list[SuspiciousFlow] = []
    for src_ip, entry in stats.items():
        syn_only = int(entry["syn_only"])  # type: ignore[arg-type]
        ack_count = int(entry["ack"])  # type: ignore[arg-type]
        rst_count = int(entry["rst"])  # type: ignore[arg-type]
        ports = sorted(entry["ports"])  # type: ignore[arg-type]
        targets = sorted(entry["targets"])  # type: ignore[arg-type]

        is_port_scan = len(ports) >= config.port_scan_min_ports
        is_syn_burst = syn_only >= config.syn_flood_min_syns and syn_only > max(ack_count * 2, 1)
        is_rst_burst = rst_count >= config.rst_burst_threshold

        reasons: list[str] = []
        if is_port_scan:
            reasons.append(f"Multi-port SYN probe across {len(ports)} distinct ports")
        if is_syn_burst:
            reasons.append(
                f"High SYN-without-ACK ratio ({syn_only} SYN vs {ack_count} ACK packets)"
            )
        if is_rst_burst and not reasons:
            reasons.append(f"Elevated TCP RST burst ({rst_count} RST packets)")

        if not reasons:
            continue

        severity = "high" if (len(ports) >= 10 or syn_only >= 20) else "medium"
        findings.append(
            SuspiciousFlow(
                src_ip=src_ip,
                reason="; ".join(reasons),
                severity=severity,
                syn_count=syn_only,
                ack_count=ack_count,
                unique_ports=len(ports),
                target_ips=targets[:10],
                sample_ports=ports[:15],
            )
        )

    findings.sort(key=lambda item: (item.severity != "high", -item.unique_ports, -item.syn_count))
    return findings


def summarize_packets(
    records: list[PacketRecord],
    config: AppConfig | None = None,
) -> TrafficSummary:
    """Compute protocol distributions, top talkers/ports, timeline, and anomalies."""
    cfg = config or AppConfig.from_env()

    if not records:
        return TrafficSummary(
            total_packets=0,
            total_bytes=0,
            duration_seconds=0.0,
            start_time=None,
            end_time=None,
            protocol_counts={},
            protocol_bytes={},
            top_src_ips=[],
            top_dst_ips=[],
            top_dst_ports=[],
            dns_queries={},
            timeline=[],
            suspicious_flows=[],
        )

    total_packets = len(records)
    total_bytes = sum(r.length for r in records)
    timestamps = [r.timestamp for r in records]
    start_time = min(timestamps)
    end_time = max(timestamps)
    duration_seconds = round(max(end_time - start_time, 0.0), 3)

    proto_pkt_counter: Counter[str] = Counter()
    proto_byte_counter: Counter[str] = Counter()
    src_pkts: Counter[str] = Counter()
    src_bytes: Counter[str] = Counter()
    dst_pkts: Counter[str] = Counter()
    dst_bytes: Counter[str] = Counter()
    port_pkts: Counter[int] = Counter()
    port_bytes: Counter[int] = Counter()
    dns_counter: Counter[str] = Counter()

    for rec in records:
        proto_pkt_counter[rec.protocol] += 1
        proto_byte_counter[rec.protocol] += rec.length

        if rec.src_ip:
            src_pkts[rec.src_ip] += 1
            src_bytes[rec.src_ip] += rec.length
        if rec.dst_ip:
            dst_pkts[rec.dst_ip] += 1
            dst_bytes[rec.dst_ip] += rec.length
        if rec.dst_port is not None:
            port_pkts[rec.dst_port] += 1
            port_bytes[rec.dst_port] += rec.length
        if rec.dns_query:
            dns_counter[rec.dns_query] += 1

    ordered_protos = [proto for proto, _ in proto_pkt_counter.most_common()]
    protocol_counts = {p: proto_pkt_counter[p] for p in ordered_protos}
    protocol_bytes = {p: proto_byte_counter[p] for p in ordered_protos}

    top_src_ips = [
        TalkerStat(ip=ip, packets=count, bytes=src_bytes[ip])
        for ip, count in src_pkts.most_common(cfg.top_n)
    ]
    top_dst_ips = [
        TalkerStat(ip=ip, packets=count, bytes=dst_bytes[ip])
        for ip, count in dst_pkts.most_common(cfg.top_n)
    ]
    top_dst_ports = [
        PortStat(
            port=port,
            service=_service_name(port),
            packets=count,
            bytes=port_bytes[port],
        )
        for port, count in port_pkts.most_common(cfg.top_n)
    ]
    dns_queries = dict(dns_counter.most_common(cfg.top_n))
    timeline = _build_timeline(records, start_time, end_time, cfg.timeline_buckets)
    suspicious_flows = _detect_suspicious_flows(records, cfg)

    return TrafficSummary(
        total_packets=total_packets,
        total_bytes=total_bytes,
        duration_seconds=duration_seconds,
        start_time=start_time,
        end_time=end_time,
        protocol_counts=protocol_counts,
        protocol_bytes=protocol_bytes,
        top_src_ips=top_src_ips,
        top_dst_ips=top_dst_ips,
        top_dst_ports=top_dst_ports,
        dns_queries=dns_queries,
        timeline=timeline,
        suspicious_flows=suspicious_flows,
    )
