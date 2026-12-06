# Sentinel OT — System Architecture

This document describes the technical architecture, module responsibilities, data flows, correlation pipelines, and lifecycle state machines of **Sentinel OT — Industrial SIEM and Network Resilience**.

---

## 1. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Presentation["Presentation Layer (Main Thread — Tkinter/ttk)"]
        DASH["SentinelDashboard<br/>(sentinel.py)"]
        VIS["WSNVisualizer Toplevel<br/>(wsn_visualizer.py · Read-Only)"]
        KPI["4 KPI Cards<br/>(SIEM / Events / Active Incidents / WSN)"]
        DECK["Control Deck<br/>(Auth & Session | Virtual PLC-01 | Operations)"]
        TABLES["Monitoring Workspace<br/>(Live Events & Security Incidents + Filters)"]
        DASH --- KPI
        DASH --- DECK
        DASH --- TABLES
        DASH -->|"Open Network Visualizer (singleton)"| VIS
    end

    subgraph SecurityCore["Access Control & Industrial Logic (sentinel.py)"]
        AUTH["PBKDF2 Auth &<br/>Monotonic Sessions"]
        FW["Application Firewall<br/>(RBAC Enforcement)"]
        PLC["Virtual PLC-01<br/>(Temp, Pressure, Threshold 50-120 C)"]
        R3["Rule R3 Correlator<br/>(correlate_industrial)"]
    end

    subgraph SIEMLayer["SIEM Engine & Persistence (siem_server.py)"]
        VAL["Event Validator &<br/>Idempotent Ingest"]
        R1["Rule R1 Correlator<br/>(5 Failed Logins / 30s)"]
        DB[("SQLite Database<br/>sentinel_data/security.db")]
        HTTP["Optional HTTP API<br/>(127.0.0.1:8000)"]
    end

    subgraph WSNSubsystem["Headless WSN Resilience Subsystem"]
        WORKER["WSNBackgroundWorker<br/>(wsn_worker.py · Daemon Thread)"]
        MON["Monitor (wsn_security.py)<br/>Probes + Calibration + R5 + Recovery"]
        SIM["Topology & Packet Engine<br/>(network.py + simulation.py)"]
    end

    DASH --> AUTH
    DASH --> FW
    FW --> PLC
    FW --> R3
    AUTH --> VAL
    FW --> VAL
    PLC --> VAL
    R3 --> DB
    VAL --> R1
    VAL --> DB
    R1 --> DB
    HTTP --> VAL

    DASH -->|"Start / Stop / Jamming Toggle"| WORKER
    WORKER -->|"Thread-Safe status_snapshot()"| DASH
    WORKER -->|"Read-Only visualizer_snapshot() (500ms)"| VIS
    WORKER --> SIM
    WORKER --> MON
    MON -->|"WSN Events & R5 Incidents"| VAL
    MON --> DB
    DB -->|"1.5s Incremental Polling"| DASH
```

---

## 2. Component Responsibility Matrix

| Module | Layer | Primary Responsibilities | Thread / Process Context |
|---|---|---|---|
| `sentinel.py` | UI + OT Control Core | Dark SOC GUI (`SentinelDashboard`), incremental Treeview sync, PBKDF2 authentication, monotonic sessions, RBAC firewall, Virtual `PLC-01`, Rule `R3` correlation | Main process / Main GUI thread |
| `siem_server.py` | SIEM Core & Storage | SQLite connection & schema (`events`, `incidents`), payload validation, deduplicated ingestion, Rule `R1` correlation, optional standalone HTTP JSON endpoint | Shared library (called by main & worker threads) |
| `wsn_visualizer.py` | UI (Secondary Toplevel) | Read-only live WSN topology map (zoom/pan/node+link inspect), live baseline vs operational route overlays, lightweight worker-driven packet animation, 3-panel scenario comparison, live PDR/latency history charts, 8 KPI cards | Main process / Main GUI thread (`tk.Toplevel`) |
| `wsn_worker.py` | Background Orchestrator | Thread-safe headless WSN lifecycle (`STANDBY`, `STARTING`, `CALIBRATING`, `MONITORING`, `ERROR`), jamming injection/clearing, `status_snapshot()` & `visualizer_snapshot()` single-source-of-truth snapshots, graceful shutdown (`monitor.finish()`) | In-process daemon thread (`SentinelWSNWorker`) |
| `wsn_security.py` | WSN Security Analytics | 5-batch clean calibration, 40-probe link measurement adapter, anomaly detection (`drop >= 20pp` or `latency > 2x`), `PERSISTENCE = 2`, Rule `R5` lifecycle, estimated-graph builder, 2-batch recovery verification | Runs inside `SentinelWSNWorker` thread |
| `network.py` | Topology Generator | Deterministic connected graph (`seed=42`, `distance <= 40`, `latency = 5 + 0.2*d`, `loss = 0.01`) | Called by `wsn_worker.py` |
| `simulation.py` | Routing & Packet Engine | Multi-source weighted Dijkstra (`get_routes`), `Constant` / `Custom Case` / `Mobile` jamming geometry, probabilistic packet transmission (`transmit`) | Called by `wsn_worker.py` & `wsn_security.py` |
| `main.py` | Developer Tool (Legacy) | Standalone 3-panel visual WSN comparator & CSV/PDF exporter; **excluded** from normal Sentinel OT demonstration workflow | Standalone optional process |

---

## 3. Module Dependency Graph

```mermaid
flowchart LR
    sentinel["sentinel.py"] --> siem["siem_server.py"]
    sentinel --> worker["wsn_worker.py"]
    sentinel --> vis["wsn_visualizer.py"]
    vis -.->|"read-only snapshot"| worker
    worker --> network["network.py"]
    worker --> simulation["simulation.py"]
    worker --> wsnsec["wsn_security.py"]
    wsnsec --> siem
    wsnsec --> simulation
    main["main.py (optional dev tool)"] --> network
    main --> simulation
    main -.->|"--sentinel flag"| wsnsec
```

---

## 4. Event Flow Diagram

```mermaid
sequenceDiagram
    participant User as Analyst / Operator
    participant UI as SentinelDashboard (Main Thread)
    participant Core as Auth / Firewall / PLC
    participant Worker as WSNBackgroundWorker (Thread)
    participant SIEM as siem_server.ingest()
    participant DB as SQLite (security.db)

    User->>UI: Click Action (Login / Read / Write / Scenario)
    UI->>Core: authenticate() or industrial_command()
    Core->>SIEM: ingest(event_dict)
    SIEM->>DB: INSERT OR IGNORE INTO events
    SIEM->>DB: correlate() [Rule R1 if AUTH_FAILED]
    Core->>DB: correlate_industrial() [Rule R3 if COMMAND_DENIED]
    UI->>DB: refresh() -> SELECT events, incidents, counts, latest WSN
    UI->>UI: Incremental _sync_table() by stable event_id / incident_id

    loop Every 1.2s while WSN Monitoring Active
        Worker->>Worker: probe() -> anomalies() -> get_routes() -> transmit()
        Worker->>SIEM: ingest(WSN_TELEMETRY / WSN_ANOMALY / WSN_RESPONSE / WSN_RECOVERY_STATUS)
        Worker->>DB: save_incident(R5 status, evidence)
    end
```

---

## 5. Authentication & RBAC Authorization Flow

```mermaid
flowchart TD
    A["User Submits Credentials"] --> B{"User exists &<br/>PBKDF2-SHA256 matches?"}
    B -- No --> C["Emit AUTHENTICATION_FAILED (warning)"]
    C --> D["Run Rule R1 Correlator"]
    B -- Yes --> E{"Already signed in<br/>as same user?"}
    E -- Yes --> F["Keep Existing Session"]
    E -- No --> G["end_session() if active<br/>Create 1800s monotonic session"]
    G --> H["Emit AUTHENTICATION_SUCCESS (info)"]

    I["industrial_command(action, value)"] --> J{"active_session()?"}
    J -- No --> K["Reject: Login required"]
    J -- Yes --> L["Emit COMMAND_REQUEST (workstation)"]
    L --> M{"action == READ OR<br/>(action == WRITE AND role == Engineer)"}
    M -- No --> N["Emit COMMAND_DENIED (firewall, high)"]
    N --> O["Run Rule R3 Correlator"]
    M -- Yes --> P["Emit COMMAND_ALLOWED (firewall, info)"]
    P --> Q{"action == READ?"}
    Q -- Yes --> R["Emit PLC_READ & return Temp/Pressure"]
    Q -- No --> S{"Numeric & 50 <= value <= 120?"}
    S -- No --> T["Emit INVALID_VALUE (warning)<br/>Threshold unchanged"]
    S -- Yes --> U["Update PLC threshold & emit PLC_WRITE"]
```

---

## 6. R1 and R3 Correlation Workflows

### Rule R1 (`siem_server.py:correlate`)
- Triggered automatically inside `siem.ingest()` on `source == 'workstation'` and `event_type == 'AUTHENTICATION_FAILED'`.
- Queries `events` for matching `(asset_id, username)` with `received_at >= now - 30`.
- If `len(rows) >= 5`:
  - Checks for an existing `OPEN` `R1` incident for `(asset_id, username)`.
  - If present: updates `evidence` JSON list (deduplicated).
  - If absent: inserts new `R1` incident (`severity='high'`, `status='OPEN'`).

### Rule R3 (`sentinel.py:correlate_industrial`)
- Triggered by `industrial_command()` immediately after emitting `COMMAND_DENIED`.
- Scans `events` for the same `username` in the last `1800` seconds and matches:
  1. `AUTHENTICATION_SUCCESS` (`workstation`) with matching `session_id`
  2. `COMMAND_REQUEST` (`workstation`) with matching `session_id` and `request_id` within `30`s
  3. `COMMAND_DENIED` (`firewall`) with matching `session_id` and `request_id` within `30`s
- Enforces chronological order `login.received_at <= request.received_at <= denial.received_at`.
- Deduplicates into existing `OPEN` `R3` incident for `(PLC-01, username)` by merging unique evidence `event_id`s, or creates a new deterministic `uuid5(NAMESPACE_URL, request_id)` incident (`severity='high'`, `status='OPEN'`).

---

## 7. R5 Detection, Adaptive Routing & Recovery Workflow

```mermaid
stateDiagram-v2
    [*] --> CALIBRATING: Start WSN Monitoring
    CALIBRATING --> NORMAL: 5 clean batches calibrated (WSN_BASELINE)
    NORMAL --> OBSERVING: Bad link(s) detected (batch 1, bad_streak=1)
    OBSERVING --> NORMAL: Next batch clean (transient filtered)
    OBSERVING --> RESPONDING: Batch 2 abnormal (bad_streak >= 2 -> R5 OPEN -> RESPONDING)

    RESPONDING --> PARTIAL: Dijkstra PDR > unprotected + 1 (good_streak < 2)
    RESPONDING --> DEGRADED: No measurable improvement (e.g. sole gateway blocked)
    RESPONDING --> MITIGATED: healthy for 2 batches while bad links persist

    PARTIAL --> MITIGATED: healthy for 2 consecutive batches (bad links exist)
    PARTIAL --> RESOLVED: Interference cleared & healthy for 2 batches
    PARTIAL --> DEGRADED: Routing degrades below unprotected + 1

    MITIGATED --> PARTIAL: Interference worsens
    MITIGATED --> RESOLVED: Interference cleared & healthy for 2 batches

    DEGRADED --> PARTIAL: Alternate path recovers
    DEGRADED --> RESOLVED: Interference cleared & healthy for 2 batches

    RESOLVED --> NORMAL: R5 closed, defense deactivated

    RESPONDING --> MONITORING_ENDED: Stop WSN Monitoring
    PARTIAL --> MONITORING_ENDED: Stop WSN Monitoring
    MITIGATED --> MONITORING_ENDED: Stop WSN Monitoring
    DEGRADED --> MONITORING_ENDED: Stop WSN Monitoring
```

---

## 8. WSN Background Worker Lifecycle (`wsn_worker.py`)

```mermaid
stateDiagram-v2
    [*] --> STANDBY
    STANDBY --> STARTING: start() -> spawn daemon thread
    STARTING --> CALIBRATING: build_network(20, 1) succeeds
    CALIBRATING --> MONITORING: Monitor(clean_graph, 1000) finishes 5 batches
    MONITORING --> MONITORING: observe(actual_graph) every 1.2s (interruptible wait)
    STARTING --> ERROR: Unhandled exception
    CALIBRATING --> ERROR: Unhandled exception
    MONITORING --> ERROR: Unhandled exception
    STARTING --> STANDBY: stop() signal received
    CALIBRATING --> STANDBY: stop() signal received
    MONITORING --> STANDBY: stop() -> monitor.finish() -> join()
    ERROR --> STARTING: User restarts monitoring
```

- **Thread-Safety Guarantee:** `WSNBackgroundWorker` never calls Tkinter APIs. All state shared with the GUI is accessed through a `threading.Lock` via `status_snapshot()`, and all telemetry flows through SQLite (`timeout=5s`).

---

## 9. Database Interaction & Incremental UI Synchronization

- **SQLite Tables (`sentinel_data/security.db`):**
  - `events(event_id PK, timestamp, received_at, source, asset_id, event_type, username, severity, description, metadata)`
  - `incidents(incident_id PK, rule_id, title, asset_id, username, severity, status, created_at, evidence)`
- **Incremental Refresh (`SentinelDashboard._sync_table`):**
  - Polls every `1500ms` via `root.after(1500, self.periodic_refresh)`.
  - Uses stable `event_id` and `incident_id` as Treeview item IDs (`iid`).
  - Deletes only rows removed from the current query/filter, inserts only new rows at their target index, updates existing rows only when cached `(values, tags)` differ, preserves selected items and `yview()` scroll position, and auto-scrolls to bottom *only* when the user is already viewing the bottom and new rows arrive.

---

## 10. Application Startup & Shutdown Flow

1. **Startup (`sentinel.py:main`):**
   - Enables Windows DPI awareness (`SetProcessDpiAwareness(1)`).
   - Creates `tk.Tk()`, runs `siem.initialize()`, configures custom dark `ttk` theme and Windows dark title bar, initializes `WSNBackgroundWorker` in `STANDBY`, binds `WM_DELETE_WINDOW` to `close_app()`, and begins 1.5s `periodic_refresh()`.
2. **Shutdown (`SentinelDashboard.close_app`):**
   - Cancels the pending `after()` refresh callback (`_refresh_job`).
   - If `wsn_worker.is_running()`, calls `wsn_worker.stop(timeout=4.0)` so `monitor.finish()` commits any pending `WSN_MONITOR_STOPPED` event and `MONITORING_ENDED` status before destroying the root window.
   - Leaves zero orphan threads or subprocesses and keeps SQLite transactions cleanly closed.
