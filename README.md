# scapy-packet-viz

[![CI](https://img.shields.io/github/actions/workflow/status/Ruzen05/scapy-packet-viz/ci.yml?branch=main&label=CI&logo=github)](.github/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399.svg)](LICENSE)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

A production-grade offline & live PCAP network traffic analyzer, anomaly detector, dark-mode Matplotlib chart engine, Typer CLI, and FastAPI web visualizer powered by Scapy.

## Architecture

```mermaid
flowchart LR
    A["Live Sniff / .pcap / .pcapng"] --> B["Scapy Parser (services/capture.py)"]
    B --> C["Stats & Anomaly Engine (services/analyzer.py)"]
    C --> D["Headless Matplotlib Charts (services/charts.py)"]
    C --> E["Typer + Rich CLI (cli.py)"]
    D --> F["FastAPI Dark-Mode Dashboard (web.py)"]
    E --> D
```

## Features

- **Offline PCAP / PCAPNG Parsing**: Extracts timestamps, Ethernet MACs, IPv4/IPv6 addresses, protocol classification (`TCP`, `UDP`, `ICMP`, `ARP`, `DNS`, `HTTP`, `HTTPS`, `Other`), ports, packet lengths, DNS query names, and TCP flags (`SYN`, `ACK`, `RST`, `FIN`, `PSH`, `URG`) without requiring Npcap/libpcap.
- **Synthetic Sample Generator**: Built-in `generate-sample` creates a realistic 42-packet multi-protocol capture (ARP, DNS, HTTP, HTTPS, ICMP, UDP, and a 12-port TCP SYN scan burst) using Scapy `wrpcap`.
- **Heuristic Anomaly Detection**: Flags multi-port SYN probes, high SYN-without-ACK ratios, and excessive TCP RST bursts with severity ratings and targeted port/IP telemetry.
- **Headless Dark-Mode Matplotlib PNGs**: Renders protocol breakdown donuts, top talkers bar charts, top destination port charts, and packet-rate timelines directly into in-memory `BytesIO` buffers with `Agg` backend and strict `plt.close(fig)` cleanup.
- **Typer + Rich CLI**: Inspect captures in formatted terminal tables, export JSON reports and PNG charts, capture live traffic (when Npcap/libpcap and privileges are available), or launch the web server.
- **FastAPI Packet Capture Visualizer**: Dark-mode single-page dashboard for uploading `.pcap`/`.pcapng` files or loading synthetic traffic with live-rendered charts and tables.

## Installation

Using [`uv`](https://docs.astral.sh/uv/) (recommended):

```bash
git clone https://github.com/Ruzen05/scapy-packet-viz.git
cd scapy-packet-viz
uv sync --python 3.12
```

## CLI Usage

Both `packet-viz` and `python -m packet_viz` are supported:

```bash
# 1. Generate a realistic multi-protocol sample capture offline
uv run packet-viz generate-sample sample_traffic.pcap

# 2. Analyze a PCAP in the terminal, export PNG charts and JSON report
uv run packet-viz analyze sample_traffic.pcap --out-charts ./charts_out --out-json report.json

# 3. Capture live packets (requires Npcap/libpcap + Administrator/root privileges)
uv run packet-viz capture --count 100 --timeout 15 --out live.pcap

# 4. Launch the FastAPI dark-mode web visualizer
uv run packet-viz serve --host 127.0.0.1 --port 8000
```

## Web UI & API

Start the dashboard with `uv run packet-viz serve` and open `http://127.0.0.1:8000`.

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/` | `GET` | Dark-mode Packet Capture Visualizer HTML dashboard |
| `/api/analyze` | `POST` | Multipart `.pcap`/`.pcapng` upload returning full JSON summary |
| `/api/sample` | `POST` | Synthesizes and analyzes a sample PCAP in memory |
| `/api/chart/{kind}.png` | `GET` | Serves PNG chart (`protocols`, `talkers`, `ports`, `timeline`) |
| `/health` | `GET` | Service health and version check |

## Configuration

Copy `.env.example` to `.env` to customize server, chart, and anomaly thresholds:

```ini
PACKET_VIZ_HOST=127.0.0.1
PACKET_VIZ_PORT=8000
PACKET_VIZ_MAX_UPLOAD_MB=50
PACKET_VIZ_TOP_N=10
PACKET_VIZ_TIMELINE_BUCKETS=12
PACKET_VIZ_PORT_SCAN_MIN_PORTS=5
PACKET_VIZ_SYN_FLOOD_MIN_SYNS=10
```

## Docker

```bash
docker build -t scapy-packet-viz .
docker run --rm -p 8000:8000 scapy-packet-viz
```

## Development & CI

The [GitHub Actions workflow](.github/workflows/ci.yml) validates formatting, linting, offline tests, and the CLI entrypoint across Python 3.11 and 3.12:

```bash
uv run ruff format --check .
uv run ruff check .
uv run pytest -v
```

## License

MIT License — see [LICENSE](LICENSE).
