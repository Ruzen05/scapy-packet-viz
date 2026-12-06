"""PCAP ingestion, live packet capture, and synthetic capture generation via Scapy."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

# Silence Scapy's noisy missing-libpcap warning during offline PCAP parsing/writing.
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.all import (  # noqa: E402
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    IPv6,
    Raw,
    conf,
    rdpcap,
    sniff,
    wrpcap,
)
from scapy.error import Scapy_Exception  # noqa: E402

from packet_viz.models import PacketRecord  # noqa: E402

conf.verb = 0

_TCP_FLAG_BITS: tuple[tuple[int, str], ...] = (
    (0x02, "SYN"),
    (0x10, "ACK"),
    (0x04, "RST"),
    (0x01, "FIN"),
    (0x08, "PSH"),
    (0x20, "URG"),
)

_HTTP_PREFIXES: tuple[bytes, ...] = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"HTTP/",
)


class CaptureError(RuntimeError):
    """Raised when live packet capture or PCAP parsing cannot be completed."""


def _extract_tcp_flags(tcp_layer: Any) -> list[str]:
    """Decode TCP flag bitmask into canonical flag names."""
    flag_val = int(tcp_layer.flags)
    return [name for bit, name in _TCP_FLAG_BITS if flag_val & bit]


def _extract_dns_query(pkt: Any) -> str | None:
    """Return the queried domain name for DNS query packets (`qr == 0`)."""
    if not pkt.haslayer(DNS):
        return None
    dns_layer = pkt[DNS]
    if getattr(dns_layer, "qr", 1) != 0 or not pkt.haslayer(DNSQR):
        return None
    raw_qname = pkt[DNSQR].qname
    if isinstance(raw_qname, bytes):
        domain = raw_qname.decode("utf-8", errors="replace").rstrip(".")
    else:
        domain = str(raw_qname).rstrip(".")
    return domain or None


def _has_http_payload(pkt: Any) -> bool:
    """Check whether packet payload begins with an HTTP request or status line."""
    if not pkt.haslayer(Raw):
        return False
    payload = bytes(pkt[Raw].load)[:16]
    return payload.startswith(_HTTP_PREFIXES)


def _classify_transport(
    pkt: Any,
    src_port: int | None,
    dst_port: int | None,
    has_dns: bool,
) -> str:
    """Classify a TCP/UDP packet into an application or transport protocol."""
    ports = {p for p in (src_port, dst_port) if p is not None}
    if has_dns or 53 in ports:
        return "DNS"
    if pkt.haslayer(TCP):
        if ports & {443, 8443}:
            return "HTTPS"
        if ports & {80, 8080} or _has_http_payload(pkt):
            return "HTTP"
        return "TCP"
    return "UDP"


def _has_icmp_layer(pkt: Any) -> bool:
    """Detect IPv4 ICMP and IPv6 ICMPv6 layers cleanly."""
    if pkt.haslayer(ICMP):
        return True
    return any(layer.__name__.startswith("ICMP") for layer in pkt.layers())


def parse_packet(pkt: Any) -> PacketRecord:
    """Convert a Scapy packet into a normalized :class:`PacketRecord`."""
    timestamp = float(getattr(pkt, "time", 0.0))
    length = len(pkt)

    src_mac: str | None = None
    dst_mac: str | None = None
    if pkt.haslayer(Ether):
        src_mac = str(pkt[Ether].src)
        dst_mac = str(pkt[Ether].dst)

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return PacketRecord(
            timestamp=timestamp,
            src_ip=str(arp.psrc),
            dst_ip=str(arp.pdst),
            src_mac=src_mac or str(arp.hwsrc),
            dst_mac=dst_mac or str(arp.hwdst),
            protocol="ARP",
            length=length,
            info=f"ARP op={arp.op} {arp.psrc} -> {arp.pdst}",
        )

    src_ip: str | None = None
    dst_ip: str | None = None
    if pkt.haslayer(IP):
        src_ip = str(pkt[IP].src)
        dst_ip = str(pkt[IP].dst)
    elif pkt.haslayer(IPv6):
        src_ip = str(pkt[IPv6].src)
        dst_ip = str(pkt[IPv6].dst)

    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: list[str] = []
    dns_query = _extract_dns_query(pkt)
    has_dns = pkt.haslayer(DNS)

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = _extract_tcp_flags(tcp)
        protocol = _classify_transport(pkt, src_port, dst_port, has_dns)
        flag_str = ",".join(tcp_flags) if tcp_flags else "NONE"
        info = f"{protocol} {src_port} -> {dst_port} [{flag_str}]"
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        protocol = _classify_transport(pkt, src_port, dst_port, has_dns)
        info = f"DNS query {dns_query}" if dns_query else f"{protocol} {src_port} -> {dst_port}"
    elif _has_icmp_layer(pkt):
        protocol = "ICMP"
        info = f"ICMP {src_ip or '?'} -> {dst_ip or '?'}"
    else:
        protocol = "Other"
        info = pkt.summary()

    return PacketRecord(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_mac=src_mac,
        dst_mac=dst_mac,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        dns_query=dns_query,
        tcp_flags=tcp_flags,
        info=info,
    )


def analyze_pcap(pcap_path: str | Path) -> list[PacketRecord]:
    """Read a `.pcap` or `.pcapng` file via Scapy and extract normalized packet records."""
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    try:
        packets = rdpcap(str(path))
    except (OSError, Scapy_Exception, ValueError) as exc:
        raise CaptureError(f"Failed to parse PCAP file '{path}': {exc}") from exc

    return [parse_packet(pkt) for pkt in packets]


def live_capture(
    interface: str | None = None,
    count: int = 100,
    timeout: int | None = 15,
    bpf_filter: str | None = None,
    out_pcap: str | Path | None = None,
) -> list[PacketRecord]:
    """Capture live network packets using Scapy's `sniff()`.

    Raises :class:`CaptureError` with an actionable hint when Npcap/libpcap
    or elevated privileges are unavailable.
    """
    sniff_kwargs: dict[str, Any] = {"count": count}
    if interface:
        sniff_kwargs["iface"] = interface
    if timeout is not None:
        sniff_kwargs["timeout"] = timeout
    if bpf_filter:
        sniff_kwargs["filter"] = bpf_filter

    try:
        packets = sniff(**sniff_kwargs)
    except (PermissionError, OSError, RuntimeError, Scapy_Exception) as exc:
        raise CaptureError(
            "Live capture failed. Ensure Npcap (Windows) or libpcap (Linux/macOS) is "
            "installed and run with Administrator/root privileges. For offline analysis, "
            "use `packet-viz generate-sample` and `packet-viz analyze`. "
            f"Underlying error: {exc}"
        ) from exc

    if out_pcap is not None and len(packets) > 0:
        out_path = Path(out_pcap)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        wrpcap(str(out_path), packets)

    return [parse_packet(pkt) for pkt in packets]


def _stamp(pkt: Any, ts: float) -> Any:
    """Assign an explicit timestamp to a synthesized packet."""
    pkt.time = ts
    return pkt


def generate_sample_pcap(out_path: str | Path) -> Path:
    """Synthesize a realistic multi-protocol PCAP file using Scapy `wrpcap`.

    Works completely offline without Npcap or libpcap. Includes ARP, DNS,
    HTTP, HTTPS, ICMP, UDP, and a 12-port TCP SYN scan burst.
    """
    destination = Path(out_path)
    destination.parent.mkdir(parents=True, exist_ok=True)

    base_ts = 1_765_000_000.0
    packets: list[Any] = []
    client_ip = "192.168.1.10"
    client_mac = "aa:bb:cc:dd:ee:10"
    gw_ip = "192.168.1.1"
    gw_mac = "aa:bb:cc:dd:ee:01"

    # 1. ARP resolution (2 packets)
    packets.append(
        _stamp(
            Ether(src=client_mac, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, psrc=client_ip, pdst=gw_ip, hwsrc=client_mac),
            base_ts + 0.0,
        )
    )
    packets.append(
        _stamp(
            Ether(src=gw_mac, dst=client_mac)
            / ARP(op=2, psrc=gw_ip, pdst=client_ip, hwsrc=gw_mac, hwdst=client_mac),
            base_ts + 0.05,
        )
    )

    # 2. DNS queries & responses (6 packets: 3 queries + 3 responses)
    dns_targets = [
        ("api.example.com", "93.184.216.34", 0.50),
        ("github.com", "140.82.121.4", 0.85),
        ("cdn.cloudflare.net", "104.16.132.229", 1.20),
    ]
    for idx, (domain, resolved_ip, offset) in enumerate(dns_targets):
        sport = 51000 + idx
        tx_id = 0x1000 + idx
        packets.append(
            _stamp(
                Ether(src=client_mac, dst=gw_mac)
                / IP(src=client_ip, dst="8.8.8.8")
                / UDP(sport=sport, dport=53)
                / DNS(id=tx_id, rd=1, qd=DNSQR(qname=domain)),
                base_ts + offset,
            )
        )
        packets.append(
            _stamp(
                Ether(src=gw_mac, dst=client_mac)
                / IP(src="8.8.8.8", dst=client_ip)
                / UDP(sport=53, dport=sport)
                / DNS(
                    id=tx_id,
                    qr=1,
                    aa=1,
                    rd=1,
                    ra=1,
                    qd=DNSQR(qname=domain),
                    an=DNSRR(rrname=domain, ttl=120, rdata=resolved_ip),
                ),
                base_ts + offset + 0.04,
            )
        )

    # 3. HTTP session on port 80 (6 packets)
    http_server = "93.184.216.34"
    http_frames: list[tuple[str, str, int, int, str, bytes, float]] = [
        (client_ip, http_server, 52100, 80, "S", b"", 2.00),
        (http_server, client_ip, 80, 52100, "SA", b"", 2.05),
        (client_ip, http_server, 52100, 80, "A", b"", 2.08),
        (
            client_ip,
            http_server,
            52100,
            80,
            "PA",
            b"GET /status HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
            2.15,
        ),
        (
            http_server,
            client_ip,
            80,
            52100,
            "PA",
            b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{"status":"ok"}',
            2.40,
        ),
        (client_ip, http_server, 52100, 80, "FA", b"", 2.60),
    ]
    for src, dst, sp, dp, flags, payload, offset in http_frames:
        pkt = (
            Ether(src=client_mac, dst=gw_mac)
            / IP(src=src, dst=dst)
            / TCP(sport=sp, dport=dp, flags=flags)
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        packets.append(_stamp(pkt, base_ts + offset))

    # 4. HTTPS flow on port 443 (8 packets)
    https_server = "140.82.121.4"
    https_frames: list[tuple[str, str, int, int, str, bytes, float]] = [
        (client_ip, https_server, 53200, 443, "S", b"", 3.50),
        (https_server, client_ip, 443, 53200, "SA", b"", 3.56),
        (client_ip, https_server, 53200, 443, "A", b"", 3.60),
        (client_ip, https_server, 53200, 443, "PA", b"\x16\x03\x01\x00\x40" + b"A" * 64, 3.70),
        (https_server, client_ip, 443, 53200, "PA", b"\x16\x03\x03\x00\x80" + b"B" * 128, 3.85),
        (client_ip, https_server, 53200, 443, "PA", b"\x17\x03\x03\x00\x60" + b"C" * 96, 4.10),
        (https_server, client_ip, 443, 53200, "PA", b"\x17\x03\x03\x01\x00" + b"D" * 256, 4.30),
        (client_ip, https_server, 53200, 443, "FA", b"", 4.60),
    ]
    for src, dst, sp, dp, flags, payload, offset in https_frames:
        pkt = (
            Ether(src=client_mac, dst=gw_mac)
            / IP(src=src, dst=dst)
            / TCP(sport=sp, dport=dp, flags=flags)
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        packets.append(_stamp(pkt, base_ts + offset))

    # 5. ICMP ping pairs (4 packets)
    for idx, offset in enumerate((5.50, 6.20)):
        packets.append(
            _stamp(
                Ether(src=client_mac, dst=gw_mac)
                / IP(src=client_ip, dst="1.1.1.1")
                / ICMP(type=8, id=42, seq=idx + 1)
                / Raw(load=b"ping-payload-0123456789"),
                base_ts + offset,
            )
        )
        packets.append(
            _stamp(
                Ether(src=gw_mac, dst=client_mac)
                / IP(src="1.1.1.1", dst=client_ip)
                / ICMP(type=0, id=42, seq=idx + 1)
                / Raw(load=b"ping-payload-0123456789"),
                base_ts + offset + 0.03,
            )
        )

    # 6. UDP non-DNS traffic (NTP-like on port 123, 4 packets)
    for idx, offset in enumerate((7.00, 7.30, 7.60, 7.90)):
        packets.append(
            _stamp(
                Ether(src=client_mac, dst=gw_mac)
                / IP(src="192.168.1.20", dst="172.16.0.5")
                / UDP(sport=44000 + idx, dport=123)
                / Raw(load=b"\x1b" + b"\x00" * 47),
                base_ts + offset,
            )
        )

    # 7. Mini TCP SYN port-scan burst (12 packets across 12 distinct ports)
    scanner_ip = "10.0.0.99"
    scan_ports = [21, 22, 23, 25, 110, 135, 139, 445, 1433, 3306, 3389, 5432]
    for idx, dport in enumerate(scan_ports):
        packets.append(
            _stamp(
                Ether(src="de:ad:be:ef:00:99", dst=client_mac)
                / IP(src=scanner_ip, dst=client_ip)
                / TCP(sport=60000 + idx, dport=dport, flags="S"),
                base_ts + 9.0 + idx * 0.25,
            )
        )

    wrpcap(str(destination), packets)
    return destination
