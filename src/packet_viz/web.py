"""FastAPI web server and dark-mode Packet Capture Visualizer UI."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response

from packet_viz import __version__
from packet_viz.config import AppConfig
from packet_viz.models import TrafficSummary
from packet_viz.services.analyzer import summarize_packets
from packet_viz.services.capture import CaptureError, analyze_pcap, generate_sample_pcap
from packet_viz.services.charts import CHART_KINDS, render_all_charts

_ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>scapy-packet-viz | Packet Capture Visualizer</title>
  <style>
    :root {
      --bg: #070b14;
      --surface: #0f172a;
      --surface-2: #162033;
      --border: #1e293b;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --indigo: #818cf8;
      --emerald: #34d399;
      --amber: #fbbf24;
      --rose: #f87171;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: radial-gradient(circle at top right, #111c36 0%, var(--bg) 55%);
      color: var(--text);
      min-height: 100vh;
    }
    .container {
      max-width: 1280px;
      margin: 0 auto;
      padding: 28px 20px 48px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      margin-bottom: 24px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
    }
    .brand h1 {
      margin: 0;
      font-size: 1.55rem;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .badge {
      font-size: 0.72rem;
      padding: 3px 9px;
      border-radius: 999px;
      background: rgba(56, 189, 248, 0.14);
      color: var(--accent);
      border: 1px solid rgba(56, 189, 248, 0.35);
      font-weight: 600;
    }
    .brand p {
      margin: 6px 0 0;
      color: var(--muted);
      font-size: 0.92rem;
    }
    .upload-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px 20px;
      margin-bottom: 24px;
    }
    input[type="file"] {
      color: var(--muted);
      font-size: 0.9rem;
      flex: 1;
      min-width: 220px;
    }
    button {
      border: none;
      border-radius: 10px;
      padding: 10px 18px;
      font-weight: 600;
      font-size: 0.9rem;
      cursor: pointer;
      transition: transform 0.12s ease, opacity 0.15s ease;
    }
    button:hover { opacity: 0.92; transform: translateY(-1px); }
    button:disabled { opacity: 0.5; cursor: not-allowed; transform: none; }
    .btn-primary {
      background: linear-gradient(135deg, #0ea5e9, #6366f1);
      color: #ffffff;
    }
    .btn-secondary {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
    }
    .status-text {
      width: 100%;
      font-size: 0.86rem;
      color: var(--muted);
    }
    .kpis {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px 18px;
    }
    .kpi-label {
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }
    .kpi-value {
      margin-top: 8px;
      font-size: 1.65rem;
      font-weight: 700;
      color: var(--text);
    }
    .charts-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
      gap: 18px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px;
      overflow: hidden;
    }
    .card h2 {
      margin: 0 0 12px;
      font-size: 1rem;
      color: var(--text);
    }
    .chart-img {
      width: 100%;
      border-radius: 10px;
      display: block;
      background: #0b1120;
    }
    .tables-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
      gap: 18px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }
    th, td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
    }
    th {
      color: var(--muted);
      font-weight: 600;
      font-size: 0.78rem;
      text-transform: uppercase;
    }
    .alert-box {
      padding: 12px 14px;
      border-radius: 10px;
      background: rgba(248, 113, 113, 0.1);
      border: 1px solid rgba(248, 113, 113, 0.35);
      margin-bottom: 10px;
      font-size: 0.88rem;
    }
    .alert-box.medium {
      background: rgba(251, 191, 36, 0.1);
      border-color: rgba(251, 191, 36, 0.35);
    }
    .muted { color: var(--muted); font-size: 0.9rem; }
    .hidden { display: none; }
    @media (max-width: 540px) {
      .charts-grid { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <h1>scapy-packet-viz <span class="badge">Packet Capture Visualizer</span></h1>
        <p>
          Upload a <code>.pcap</code> or <code>.pcapng</code> file for offline protocol analysis,
          Matplotlib charts, and anomaly detection.
        </p>
      </div>
    </header>

    <form id="uploadForm" class="upload-bar">
      <input id="pcapFile" type="file" accept=".pcap,.pcapng" />
      <button id="analyzeBtn" type="submit" class="btn-primary">Analyze PCAP</button>
      <button id="sampleBtn" type="button" class="btn-secondary">Load Sample Capture</button>
      <div id="statusText" class="status-text">
        Ready. Upload a capture file or load the synthetic sample capture.
      </div>
    </form>

    <section id="resultsSection" class="hidden">
      <div class="kpis">
        <div class="kpi">
          <div class="kpi-label">Total Packets</div>
          <div id="kpiPackets" class="kpi-value">0</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Total Volume</div>
          <div id="kpiBytes" class="kpi-value">0 B</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Capture Duration</div>
          <div id="kpiDuration" class="kpi-value">0.00s</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Suspicious Flows</div>
          <div id="kpiAlerts" class="kpi-value">0</div>
        </div>
      </div>

      <div class="charts-grid">
        <div class="card">
          <h2>Protocol Breakdown</h2>
          <img id="chartProtocols" class="chart-img" alt="Protocol Breakdown" />
        </div>
        <div class="card">
          <h2>Top Source IPs</h2>
          <img id="chartTalkers" class="chart-img" alt="Top Talkers" />
        </div>
        <div class="card">
          <h2>Top Destination Ports</h2>
          <img id="chartPorts" class="chart-img" alt="Top Destination Ports" />
        </div>
        <div class="card">
          <h2>Packet Timeline</h2>
          <img id="chartTimeline" class="chart-img" alt="Packet Timeline" />
        </div>
      </div>

      <div class="tables-grid">
        <div class="card">
          <h2>Anomaly &amp; Port-Scan Alerts</h2>
          <div id="alertsContainer" class="muted">No suspicious flows detected.</div>
        </div>
        <div class="card">
          <h2>Top Destination Ports</h2>
          <table>
            <thead><tr><th>Port</th><th>Service</th><th>Packets</th><th>Bytes</th></tr></thead>
            <tbody id="portsBody"></tbody>
          </table>
        </div>
        <div class="card">
          <h2>DNS Queries</h2>
          <table>
            <thead><tr><th>Domain</th><th>Count</th></tr></thead>
            <tbody id="dnsBody"></tbody>
          </table>
        </div>
      </div>
    </section>
  </div>

  <script>
    const uploadForm = document.getElementById("uploadForm");
    const fileInput = document.getElementById("pcapFile");
    const analyzeBtn = document.getElementById("analyzeBtn");
    const sampleBtn = document.getElementById("sampleBtn");
    const statusText = document.getElementById("statusText");
    const resultsSection = document.getElementById("resultsSection");

    function setBusy(busy, message) {
      analyzeBtn.disabled = busy;
      sampleBtn.disabled = busy;
      statusText.textContent = message;
    }

    function renderSummary(filename, summary) {
      resultsSection.classList.remove("hidden");
      const durationStr = `${summary.duration_seconds.toFixed(2)}s`;
      document.getElementById("kpiPackets").textContent = summary.total_packets.toLocaleString();
      document.getElementById("kpiBytes").textContent = `${summary.total_bytes.toLocaleString()} B`;
      document.getElementById("kpiDuration").textContent = durationStr;
      document.getElementById("kpiAlerts").textContent = summary.suspicious_flows.length;

      const bust = Date.now();
      document.getElementById("chartProtocols").src = `/api/chart/protocols.png?t=${bust}`;
      document.getElementById("chartTalkers").src = `/api/chart/talkers.png?t=${bust}`;
      document.getElementById("chartPorts").src = `/api/chart/ports.png?t=${bust}`;
      document.getElementById("chartTimeline").src = `/api/chart/timeline.png?t=${bust}`;

      const alertsEl = document.getElementById("alertsContainer");
      if (summary.suspicious_flows.length === 0) {
        alertsEl.innerHTML = '<span class="muted">No suspicious flows detected.</span>';
      } else {
        alertsEl.innerHTML = summary.suspicious_flows.map(f => `
          <div class="alert-box ${f.severity}">
            <strong>[${f.severity.toUpperCase()}] ${f.src_ip}</strong><br/>
            ${f.reason}<br/>
            <span class="muted">
              SYN: ${f.syn_count} | ACK: ${f.ack_count} | Unique Ports: ${f.unique_ports}
            </span>
          </div>
        `).join("");
      }

      const portsBody = document.getElementById("portsBody");
      portsBody.innerHTML = summary.top_dst_ports.map(p => `
        <tr><td>${p.port}</td><td>${p.service}</td><td>${p.packets}</td><td>${p.bytes.toLocaleString()}</td></tr>
      `).join("") || '<tr><td colspan="4" class="muted">No port traffic</td></tr>';

      const dnsEntries = Object.entries(summary.dns_queries || {});
      const dnsBody = document.getElementById("dnsBody");
      dnsBody.innerHTML = dnsEntries.map(([domain, count]) => `
        <tr><td>${domain}</td><td>${count}</td></tr>
      `).join("") || '<tr><td colspan="2" class="muted">No DNS queries</td></tr>';

      statusText.textContent = `Analyzed "${filename}" — ${summary.total_packets} packets parsed.`;
    }

    uploadForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!fileInput.files || fileInput.files.length === 0) {
        statusText.textContent = "Please choose a .pcap or .pcapng file first.";
        return;
      }
      const formData = new FormData();
      formData.append("file", fileInput.files[0]);
      setBusy(true, `Analyzing ${fileInput.files[0].name}...`);
      try {
        const res = await fetch("/api/analyze", { method: "POST", body: formData });
        const payload = await res.json();
        if (!res.ok) throw new Error(payload.detail || "Analysis failed");
        renderSummary(payload.filename, payload.summary);
      } catch (err) {
        statusText.textContent = `Error: ${err.message}`;
      } finally {
        analyzeBtn.disabled = false;
        sampleBtn.disabled = false;
      }
    });

    sampleBtn.addEventListener("click", async () => {
      setBusy(true, "Generating and analyzing synthetic multi-protocol sample...");
      try {
        const res = await fetch("/api/sample", { method: "POST" });
        const payload = await res.json();
        if (!res.ok) throw new Error(payload.detail || "Sample generation failed");
        renderSummary(payload.filename, payload.summary);
      } catch (err) {
        statusText.textContent = `Error: ${err.message}`;
      } finally {
        analyzeBtn.disabled = false;
        sampleBtn.disabled = false;
      }
    });
  </script>
</body>
</html>
"""


def _store_analysis(app: FastAPI, filename: str, summary: TrafficSummary) -> dict[str, Any]:
    """Render charts and cache the latest analysis state on the FastAPI app."""
    app.state.latest_filename = filename
    app.state.latest_summary = summary
    app.state.latest_charts = render_all_charts(summary)
    return {"filename": filename, "summary": summary.to_dict()}


def create_app(config: AppConfig | None = None) -> FastAPI:
    """Create and configure the FastAPI Packet Capture Visualizer application."""
    cfg = config or AppConfig.from_env()
    application = FastAPI(
        title="scapy-packet-viz",
        description="Packet Capture Visualizer & PCAP Anomaly Analyzer",
        version=__version__,
    )
    application.state.config = cfg
    application.state.latest_filename = None
    application.state.latest_summary = None
    application.state.latest_charts = {}

    @application.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse(content=_DASHBOARD_HTML)

    @application.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "has_analysis": application.state.latest_summary is not None,
        }

    @application.post("/api/analyze")
    async def api_analyze(file: UploadFile = File(...)) -> dict[str, Any]:  # noqa: B008
        filename = Path(file.filename or "upload.pcap").name
        suffix = Path(filename).suffix.lower()
        if suffix not in _ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail="Unsupported file type. Upload a .pcap or .pcapng file.",
            )

        raw_bytes = await file.read()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty.")

        max_bytes = cfg.max_upload_mb * 1024 * 1024
        if len(raw_bytes) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds {cfg.max_upload_mb} MB upload limit.",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir) / filename
            tmp_path.write_bytes(raw_bytes)
            try:
                records = analyze_pcap(tmp_path)
            except CaptureError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        summary = summarize_packets(records, config=cfg)
        return _store_analysis(application, filename, summary)

    @application.post("/api/sample")
    async def api_sample() -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_path = Path(tmpdir) / "sample_traffic.pcap"
            generate_sample_pcap(sample_path)
            records = analyze_pcap(sample_path)

        summary = summarize_packets(records, config=cfg)
        return _store_analysis(application, "sample_traffic.pcap", summary)

    @application.get("/api/chart/{kind}.png")
    async def api_chart(kind: str) -> Response:
        if kind not in CHART_KINDS:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown chart kind '{kind}'. Expected one of: {', '.join(CHART_KINDS)}",
            )

        png_bytes = application.state.latest_charts.get(kind)
        if png_bytes is None:
            raise HTTPException(
                status_code=404,
                detail="No capture analyzed yet. POST a PCAP to /api/analyze first.",
            )

        return Response(content=png_bytes, media_type="image/png")

    return application


app = create_app()
