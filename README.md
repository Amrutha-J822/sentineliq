# SentinelIQ

SentinelIQ is a **SOC-style alert investigation service** built with Python and [FastAPI](https://fastapi.tiangolo.com/). It accepts security alerts (for example from Splunk), gathers **Splunk log context** over an **MCP (Model Context Protocol) JSON-RPC endpoint**, enriches **IP indicators** with **AbuseIPDB** and **AlienVault OTX**, looks up **past analyst decisions** in **Splunk KV Store**, then asks **Claude (Anthropic)** to produce a structured **case brief** (verdict, confidence, MITRE mapping, evidence, and recommended actions).

A separate in-memory store holds briefs so a client UI can poll them; analyst confirm/dismiss/escalate actions can be persisted back to Splunk KV Store.

## Features

- **Webhook-driven investigations**: `POST /webhook/alert` runs the full pipeline and appends the resulting brief.
- **Splunk via MCP**: SPL queries (`index=main`, time-bounded searches) execute through `SPLUNK_MCP_ENDPOINT` using the `splunk_run_query` tool contract expected by [`agent/splunk_client.py`](agent/splunk_client.py).
- **Threat intelligence**: Per-IP AbuseIPDB and OTX lookups in [`agent/enrichment.py`](agent/enrichment.py).
- **Institutional memory**: KV Store collections `analyst_decisions` and `fp_patterns` — created on startup, queried during investigation, updated when analysts submit decisions (`POST /decision`).
- **LLM synthesis**: [`agent/llm.py`](agent/llm.py) uses Claude with a strict JSON output schema for the case brief.

## Repository layout

| Path | Purpose |
|------|---------|
| [`main.py`](main.py) | FastAPI app, CORS, routes, startup KV setup, in-memory brief list |
| [`agent/investigator.py`](agent/investigator.py) | End-to-end investigation: IOC extraction, Splunk context, enrichment, memory, LLM |
| [`agent/splunk_client.py`](agent/splunk_client.py) | MCP JSON-RPC client for SPL |
| [`agent/enrichment.py`](agent/enrichment.py) | AbuseIPDB + OTX |
| [`agent/memory.py`](agent/memory.py) | Splunk KV Store REST (collections + decisions + FP tracker) |
| [`agent/llm.py`](agent/llm.py) | Anthropic Messages API → JSON case brief |
| [`load_attack_data.py`](load_attack_data.py) | Sends sample Chaos-ransomware-style Sysmon-ish events to Splunk **HTTP Event Collector (HEC)** |
| [`test_mcp.py`](test_mcp.py) | Minimal script to verify MCP connectivity and `splunk_run_query` |
| [`data/attack_data/`](data/attack_data/) | Embedded **Splunk Attack Data** style dataset tooling and sample logs (see that subtree’s own `README.md` and license) |
| [`ui/`](ui/) | Reserved for a future front end (currently empty) |

Root [`requirements.txt`](requirements.txt) is empty in this checkout; dependencies are inferred from imports (see [Installation](#installation)).

## Prerequisites

- **Python** 3.11+ recommended (project uses a local `venv` in development).
- **Splunk** reachable for:
  - **REST** (management port, default `8089`) for KV Store with credentials.
  - **MCP** at the URL you set in `SPLUNK_MCP_ENDPOINT` with `SPLUNK_MCP_TOKEN` (Bearer).
  - **HEC** (default script uses `https://localhost:8088/services/collector/event`) if you use `load_attack_data.py`.
- An **`index=main`** (or adjust SPL in `splunk_client.py` to match your environment).
- **Anthropic API** key for Claude.
- Optional but expected for enrichment: **AbuseIPDB** and **OTX** API keys.

## Installation

Create a virtual environment and install runtime packages (minimal set based on source):

```bash
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install anthropic python-dotenv requests urllib3 fastapi uvicorn pydantic
```

Copy `.env` from a secure template (do not commit real secrets). Typical variables:

| Variable | Role |
|----------|------|
| `ANTHROPIC_API_KEY` | Claude API access |
| `SPLUNK_HOST`, `SPLUNK_PORT` | KV Store REST host/port (defaults `localhost` / `8089`) |
| `SPLUNK_USER`, `SPLUNK_PASS` | Splunk credentials for KV Store |
| `SPLUNK_MCP_ENDPOINT`, `SPLUNK_MCP_TOKEN` | MCP base URL + bearer token |
| `SPLUNK_HEC_TOKEN` | For `load_attack_data.py` → HEC |
| `ABUSEIPDB_KEY`, `OTX_KEY` | Threat intel APIs |

TLS certificate verification is **disabled** for local Splunk in `splunk_client.py` and `memory.py`; tighten this before any production deployment.

## Run the API

From the repository root:

```bash
python main.py
```

The app serves on **`0.0.0.0:8001`** with reload enabled (`uvicorn`).

- **Swagger UI**: [http://127.0.0.1:8001/docs](http://127.0.0.1:8001/docs)
- **Health**: `GET /health` — returns `{"status":"ok","briefs_count":...}`

## HTTP API

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/webhook/alert` | Body: Splunk-like alert `dict`. Runs investigation; response includes status and verdict. Brief is stored in memory. |
| `GET` | `/briefs` | Lists all briefs accumulated since process start (`{"briefs": [...]}`). |
| `POST` | `/decision` | JSON body: `alert_name`, `verdict`, `analyst`, `reason`, `ips` — saved to KV Store and FP pattern tracker. |
| `GET` | `/health` | Liveness and brief count. |

**Alert payload hints** used by [`agent/investigator.py`](agent/investigator.py): `search_name` (alert title), optional `result.user`, and extractable IPs in the serialized alert (RFC1918 and localhost IPs are skipped for enrichment).

## Optional utilities

**Load synthetic attack traffic into Splunk (HEC)** — requires `SPLUNK_HEC_TOKEN` and reachable HEC URL (edit constants in the script if needed):

```bash
python load_attack_data.py
```

**Smoke-test MCP**:

```bash
python test_mcp.py
```

## Investigation flow (summary)

1. Extract IPs from the alert JSON; read `result.user` if present.
2. Query Splunk for IP/user context (fallback: recent events from `main`).
3. Enrich external IPs via AbuseIPDB and OTX.
4. Pull up to five recent KV Store decisions for the same `alert_name`.
5. Call Claude with alert + context + enrichment + memory → parse JSON **case brief**.
6. Return brief with metadata (`alert_name`, `ips_found`, `memory_hits`).

The comment in `investigator.py` refers to six steps while the numbered prints show five consolidated stages — functionally one “LLM synthesis” step completes the pipeline.

## License and data

Application code layout is described above. Third-party datasets and tools under [`data/attack_data/`](data/attack_data/) follow that directory’s **`LICENSE`** and documentation there.
