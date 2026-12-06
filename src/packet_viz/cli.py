"""Typer + Rich command-line interface for scapy-packet-viz."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from packet_viz import __version__
from packet_viz.config import AppConfig
from packet_viz.models import TrafficSummary
from packet_viz.services.analyzer import summarize_packets
from packet_viz.services.capture import (
    CaptureError,
    analyze_pcap,
    generate_sample_pcap,
    live_capture,
)
from packet_viz.services.charts import render_all_charts

app = typer.Typer(
    name="packet-viz",
    help="Analyze PCAP files, detect suspicious flows, and visualize network traffic.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)
console = Console()


def _print_summary(summary: TrafficSummary, source_label: str) -> None:
    """Render a rich terminal dashboard for a TrafficSummary."""
    overview = (
        f"[bold cyan]Source:[/bold cyan] {source_label}    "
        f"[bold cyan]Packets:[/bold cyan] {summary.total_packets:,}    "
        f"[bold cyan]Bytes:[/bold cyan] {summary.total_bytes:,}    "
        f"[bold cyan]Duration:[/bold cyan] {summary.duration_seconds:.2f}s"
    )
    console.print(Panel(overview, title=f"scapy-packet-viz v{__version__}", border_style="cyan"))

    proto_table = Table(title="Protocol Distribution", box=box.ROUNDED, header_style="bold cyan")
    proto_table.add_column("Protocol", style="bold")
    proto_table.add_column("Packets", justify="right")
    proto_table.add_column("Share", justify="right")
    proto_table.add_column("Bytes", justify="right")

    total = max(summary.total_packets, 1)
    for proto, count in summary.protocol_counts.items():
        pct = (count / total) * 100
        byte_count = summary.protocol_bytes.get(proto, 0)
        proto_table.add_row(proto, f"{count:,}", f"{pct:.1f}%", f"{byte_count:,}")
    console.print(proto_table)

    if summary.top_src_ips:
        src_table = Table(title="Top Source IPs", box=box.ROUNDED, header_style="bold blue")
        src_table.add_column("IP Address", style="bold")
        src_table.add_column("Packets", justify="right")
        src_table.add_column("Bytes", justify="right")
        for item in summary.top_src_ips[:10]:
            src_table.add_row(item.ip, f"{item.packets:,}", f"{item.bytes:,}")
        console.print(src_table)

    if summary.top_dst_ports:
        port_table = Table(
            title="Top Destination Ports", box=box.ROUNDED, header_style="bold magenta"
        )
        port_table.add_column("Port", justify="right", style="bold")
        port_table.add_column("Service")
        port_table.add_column("Packets", justify="right")
        port_table.add_column("Bytes", justify="right")
        for p in summary.top_dst_ports[:10]:
            port_table.add_row(str(p.port), p.service, f"{p.packets:,}", f"{p.bytes:,}")
        console.print(port_table)

    if summary.dns_queries:
        dns_table = Table(title="DNS Queries", box=box.ROUNDED, header_style="bold green")
        dns_table.add_column("Domain", style="bold")
        dns_table.add_column("Queries", justify="right")
        for domain, count in summary.dns_queries.items():
            dns_table.add_row(domain, str(count))
        console.print(dns_table)

    if summary.suspicious_flows:
        alert_table = Table(
            title="Suspicious Flow Alerts", box=box.HEAVY_EDGE, header_style="bold red"
        )
        alert_table.add_column("Severity", style="bold")
        alert_table.add_column("Source IP", style="bold yellow")
        alert_table.add_column("SYN / ACK", justify="right")
        alert_table.add_column("Ports", justify="right")
        alert_table.add_column("Reason")
        for flow in summary.suspicious_flows:
            sev_style = "red" if flow.severity == "high" else "yellow"
            alert_table.add_row(
                f"[{sev_style}]{flow.severity.upper()}[/{sev_style}]",
                flow.src_ip,
                f"{flow.syn_count} / {flow.ack_count}",
                str(flow.unique_ports),
                flow.reason,
            )
        console.print(alert_table)
    else:
        console.print("[green]No suspicious flow anomalies detected.[/green]")


@app.command()
def analyze(
    pcap_file: Annotated[Path, typer.Argument(help="Path to a .pcap or .pcapng capture file.")],
    out_charts: Annotated[
        Path | None,
        typer.Option("--out-charts", help="Directory to export dark-mode PNG charts."),
    ] = None,
    out_json: Annotated[
        Path | None,
        typer.Option("--out-json", help="Write full traffic summary as JSON."),
    ] = None,
) -> None:
    """Analyze a PCAP/PCAPNG file and display traffic breakdowns and anomaly alerts."""
    config = AppConfig.from_env()
    try:
        records = analyze_pcap(pcap_file)
    except (FileNotFoundError, CaptureError) as exc:
        console.print(Panel(str(exc), title="Analysis Error", border_style="red"))
        raise typer.Exit(code=1) from exc

    summary = summarize_packets(records, config=config)
    _print_summary(summary, str(pcap_file))

    if out_charts is not None:
        out_charts.mkdir(parents=True, exist_ok=True)
        charts = render_all_charts(summary)
        for kind, png_bytes in charts.items():
            chart_path = out_charts / f"{kind}.png"
            chart_path.write_bytes(png_bytes)
        console.print(f"[cyan]Saved {len(charts)} PNG charts to[/cyan] {out_charts}")

    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(summary.to_dict(), indent=2), encoding="utf-8")
        console.print(f"[cyan]Saved JSON report to[/cyan] {out_json}")


@app.command("generate-sample")
def generate_sample(
    out_pcap: Annotated[
        Path,
        typer.Argument(help="Output path for the synthesized multi-protocol PCAP file."),
    ] = Path("sample_traffic.pcap"),
) -> None:
    """Generate a realistic offline sample PCAP (DNS, HTTP, HTTPS, ICMP, ARP, SYN scan)."""
    written = generate_sample_pcap(out_pcap)
    records = analyze_pcap(written)
    summary = summarize_packets(records)
    console.print(
        f"[green]Generated[/green] {written} "
        f"({summary.total_packets} packets, {summary.total_bytes:,} bytes)"
    )


@app.command()
def capture(
    iface: Annotated[
        str | None,
        typer.Option("--iface", help="Network interface name to capture on."),
    ] = None,
    count: Annotated[
        int,
        typer.Option("--count", min=1, help="Number of packets to capture."),
    ] = 100,
    timeout: Annotated[
        int | None,
        typer.Option("--timeout", min=1, help="Capture timeout in seconds."),
    ] = 15,
    bpf_filter: Annotated[
        str | None,
        typer.Option("--filter", help="Optional BPF capture filter expression."),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Optional path to save captured packets as PCAP."),
    ] = None,
) -> None:
    """Capture live packets from a network interface (requires Npcap/libpcap & privileges)."""
    try:
        records = live_capture(
            interface=iface,
            count=count,
            timeout=timeout,
            bpf_filter=bpf_filter,
            out_pcap=out,
        )
    except CaptureError as exc:
        console.print(Panel(str(exc), title="Live Capture Unavailable", border_style="red"))
        raise typer.Exit(code=1) from exc

    summary = summarize_packets(records)
    _print_summary(summary, f"live:{iface or 'default'}")
    if out is not None and records:
        console.print(f"[cyan]Saved live capture to[/cyan] {out}")


@app.command()
def serve(
    host: Annotated[str | None, typer.Option("--host", help="Bind address.")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Bind port.")] = None,
    reload: Annotated[
        bool, typer.Option("--reload", help="Enable auto-reload for development.")
    ] = False,
) -> None:
    """Launch the dark-mode FastAPI Packet Capture Visualizer web dashboard."""
    config = AppConfig.from_env()
    bind_host = host or config.host
    bind_port = port or config.port
    console.print(
        f"[bold cyan]Starting Packet Capture Visualizer[/bold cyan] http://{bind_host}:{bind_port}"
    )
    uvicorn.run("packet_viz.web:app", host=bind_host, port=bind_port, reload=reload)
