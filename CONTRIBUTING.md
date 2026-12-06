# Contributing to scapy-packet-viz

Thank you for your interest in contributing!

## Development Setup

This project uses `uv` and Python 3.11+ (tested on 3.12).

```bash
git clone https://github.com/Ruzen05/scapy-packet-viz.git
cd scapy-packet-viz
uv sync --python 3.12
```

## Code Quality & Testing

Before opening a pull request, ensure formatting, linting, and all offline tests pass:

```bash
uv run ruff format .
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

## Guidelines

- Keep offline PCAP tests independent of Npcap/libpcap so CI and sandboxed environments remain green.
- Use `matplotlib` with the `Agg` backend only and always close figures (`plt.close(fig)`).
- Follow PEP 8 / Ruff conventions and include docstrings and type hints on new public functions and models.
