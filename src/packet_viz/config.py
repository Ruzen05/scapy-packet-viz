"""Application configuration loaded from environment variables and `.env`."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Typed configuration for CLI, analyzer, and FastAPI web dashboard."""

    host: str = "127.0.0.1"
    port: int = 8000
    max_upload_mb: int = 50
    top_n: int = 10
    timeline_buckets: int = 12
    port_scan_min_ports: int = 5
    syn_flood_min_syns: int = 10
    rst_burst_threshold: int = 15

    @classmethod
    def from_env(cls) -> AppConfig:
        """Load configuration from `.env` and environment variables."""
        load_dotenv()
        return cls(
            host=os.getenv("PACKET_VIZ_HOST", "127.0.0.1"),
            port=_int_env("PACKET_VIZ_PORT", 8000),
            max_upload_mb=_int_env("PACKET_VIZ_MAX_UPLOAD_MB", 50),
            top_n=_int_env("PACKET_VIZ_TOP_N", 10),
            timeline_buckets=_int_env("PACKET_VIZ_TIMELINE_BUCKETS", 12),
            port_scan_min_ports=_int_env("PACKET_VIZ_PORT_SCAN_MIN_PORTS", 5),
            syn_flood_min_syns=_int_env("PACKET_VIZ_SYN_FLOOD_MIN_SYNS", 10),
            rst_burst_threshold=_int_env("PACKET_VIZ_RST_BURST_THRESHOLD", 15),
        )
