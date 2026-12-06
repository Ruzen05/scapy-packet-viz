# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-06

### Added
- Core Scapy PCAP/PCAPNG parser (`analyze_pcap`), live capture wrapper (`live_capture`), and synthetic multi-protocol PCAP generator (`generate_sample_pcap`).
- Traffic analyzer computing protocol breakdowns, top talkers, top destination ports, DNS query counts, timeline buckets, and port-scan / SYN-burst anomaly heuristics.
- Headless dark-mode Matplotlib PNG chart suite (protocol donut, top talkers, top destination ports, packet timeline).
- Typer + Rich CLI (`analyze`, `generate-sample`, `capture`, `serve`) and `python -m packet_viz` entry point.
- FastAPI dark-mode web dashboard (`GET /`, `POST /api/analyze`, `POST /api/sample`, `GET /api/chart/{kind}.png`, `GET /health`).
- Offline test suite covering capture/analyzer, PNG chart generation, and FastAPI endpoints without requiring Npcap/libpcap.
