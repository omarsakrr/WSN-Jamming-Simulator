# Sentinel OT — Industrial SIEM and Network Resilience

**Sentinel OT** is an integrated industrial cybersecurity desktop prototype combining Role-Based Access Control (RBAC), virtual PLC monitoring, SQLite-backed SIEM event correlation (`R1`, `R3`, `R5`), and headless observation-driven Wireless Sensor Network (WSN) anomaly detection and adaptive Dijkstra routing inside a single dark-mode Security Operations Center (SOC) interface.

---

## Key Capabilities

- **Dark Enterprise SOC Dashboard (`sentinel.py`):** Four real-data KPI cards (`SIEM STATUS`, `SECURITY EVENTS`, `ACTIVE INCIDENTS`, `WIRELESS NETWORK`), authentication & session management, virtual PLC telemetry panel, grouped industrial operations, incremental-sync `Live Events` and `Security Incidents` tables with search/severity filtering, and a semantic notification bar.
- **Authentication & Backend RBAC:** PBKDF2-HMAC-SHA256 (`200,000` iterations, random 16-byte salt, constant-time verification), 30-minute monotonic sessions, and backend firewall enforcement distinguishing `Operator` (read-only) and `Engineer` (read + threshold write within `50–120 °C`).
- **SIEM Correlation Engine (`siem_server.py`, `sentinel.py`, `wsn_security.py`):**
  - **R1:** Repeated authentication failures (`>= 5` failures for the same asset/user within `30` seconds).
  - **R3:** Unauthorized industrial command correlation (`AUTHENTICATION_SUCCESS` → `COMMAND_REQUEST` → `COMMAND_DENIED` by matching `session_id` and `request_id`).
  - **R5:** Persistent wireless link anomalies (`>= 2` consecutive batches with `>= 20` pp PDR drop or `> 2×` baseline latency) triggering measurement-based weighted Dijkstra rerouting and verified recovery.
- **Integrated Headless WSN Monitoring (`wsn_worker.py`):** Runs baseline calibration, link probing, simulated jamming injection/clearance, adaptive routing, and recovery verification in a background thread directly controlled from Sentinel OT—no second GUI window opens during normal operation.

---

## Architecture Overview

| File | Role |
|---|---|
| `sentinel.py` | Main Sentinel OT desktop GUI, authentication, RBAC firewall, virtual `PLC-01`, Rule `R3` |
| `siem_server.py` | SQLite database (`sentinel_data/security.db`), validation, deduplication, Rule `R1`, optional HTTP API |
| `wsn_worker.py` | Headless background WSN worker thread (`Start/Stop WSN Monitoring`, `Inject/Clear Jamming`) |
| `wsn_security.py` | Clean baseline calibration, link probe adapter, anomaly detection, Rule `R5`, recovery verification |
| `network.py` | Connected wireless mesh topology generator |
| `simulation.py` | Multi-source weighted Dijkstra routing, jamming models (`Constant`, `Custom Case`, `Mobile`), packet simulation |
| `main.py` | Optional standalone legacy/developer 3-panel WSN comparison tool (not launched during normal Sentinel OT operation) |

---

## Quick Start (Windows)

From the repository root (`D:\UNI\Year 4\Semester 7\Cyber Physical Systems Security\Sentinel-OT`):

```powershell
.\.venv\Scripts\python.exe sentinel.py
```

If setting up a fresh virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe sentinel.py
```

---

## Study & Engineering Documentation

All technical, demonstration, and verification documentation is available in [`docs/`](docs/):

1. **[Complete Study Guide](docs/SENTINEL_OT_COMPLETE_STUDY_GUIDE.md)** — Full 14-chapter learning guide from OT/SIEM fundamentals through algorithms, exact formulas, actual-vs-simulated breakdown, and 32 viva Q&As (with Egyptian Arabic concept clarifications).
2. **[Live Demonstration Runbook](docs/SENTINEL_OT_DEMONSTRATION_RUNBOOK.md)** — 16-step presenter script covering every feature using only the Sentinel OT dashboard.
3. **[System Architecture](docs/SENTINEL_OT_ARCHITECTURE.md)** — Component matrix, module dependency graph, event/auth/correlation flows, and state machines with Mermaid diagrams.
4. **[QA & Test Report](docs/SENTINEL_OT_TEST_REPORT.md)** — Executed isolated test matrix, observed measurements across all 10 WSN simulation modes, defects fixed, and database integrity verification.

---

## Scope Disclaimer

Sentinel OT is an application-level academic cybersecurity prototype. Authentication, RBAC enforcement, SQLite SIEM correlation, and weighted Dijkstra routing are real software implementations; `PLC-01` and wireless RF links/jamming are software simulations rather than physical industrial hardware or RF transceivers.
