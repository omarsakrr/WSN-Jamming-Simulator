# Sentinel OT — Complete Study Guide

**Product:** Sentinel OT — Industrial SIEM and Network Resilience  
**Audience:** Students preparing to understand, operate, and defend Sentinel OT from first principles.  
**Note on Style:** Technical concepts are explained in clear English using accurate terminology, accompanied by short Egyptian Arabic clarifications where helpful to build intuition. Every formula, threshold, file path, and behavior in this guide comes directly from the actual source code in this repository.

---

## Chapter 1 — Project Fundamentals

### What is OT (Operational Technology)?
**Operational Technology (OT)** refers to hardware and software that directly monitor or control physical industrial processes—such as temperature sensors, pressure valves, power grids, water treatment plants, and factory lines.  
*(ببساطة: الـ OT هو الأنظمة اللي بتتحكم في حاجات مادية حقيقية زي المواتير والحساسات ودرجات الحرارة في المصانع والمحطات، مش مجرد أجهزة كمبيوتر مكتبية.)*

### What is Industrial Cybersecurity?
**Industrial Cybersecurity** protects OT networks and control devices against unauthorized access, malicious commands, and communication disruptions. Unlike traditional IT security (where Confidentiality usually comes first), OT prioritizes **Availability** and **Integrity** because stopping a plant or modifying a safety threshold can cause physical damage or safety hazards.

### What is an Industrial Control System (ICS)?
An **Industrial Control System (ICS)** is the overall system combining workstations (operator/engineer terminals), controllers (PLCs), sensors, actuators, and communication networks to run an industrial process automatically.

### What is a PLC (Programmable Logic Controller)?
A **PLC** is a rugged industrial computer that reads values from sensors (e.g., temperature, pressure) and enforces safety limits or controls machinery (e.g., safety thresholds).  
In Sentinel OT, `PLC-01` is a **virtual/simulated PLC** inside `sentinel.py` that holds `temperature`, `pressure`, and `threshold` (`50–120 °C`).

### What is a Wireless Sensor Network (WSN)?
A **Wireless Sensor Network (WSN)** is a mesh of wireless sensor nodes (`S1`, `S2`, ..., `S20`) that forward measurements hop-by-hop to one or more **Gateways** (`Gateway`, `Gateway2`, ...) so the control center can monitor equipment without laying cables everywhere.  
*(الشبكة اللاسلكية بتخلي الحساسات تبعت القراءات لبعضها لحد ما توصل للبوابة `Gateway`، لكن لأنها لاسلكية بتكون عرضة للتشويش `Jamming`.)*

### What is a SIEM (Security Information and Event Management)?
A **SIEM** collects security events from multiple sources (workstations, firewalls, PLCs, wireless monitors), stores them centrally, correlates related events over time, and raises **security incidents** when suspicious patterns occur.  
*(الـ SIEM عامل زي "غرفة المراقبة المركزية" اللي بتجمع كل الأحداث من كل الأجزاء وتربطها ببعض عشان تكتشف الهجمات تلقائياً.)*

### What Industrial Problem is Sentinel OT Addressing?
Industrial environments face two simultaneous classes of threats:
1. **Access & Command Abuse:** Brute-force login attempts (trying to break into an engineering workstation) or privilege misuse (an Operator trying to overwrite a PLC safety threshold reserved for Engineers).
2. **Wireless Availability Attacks (Jamming):** RF interference degrades wireless sensor links, dropping telemetry packets and blinding the PLC/operator unless interference is detected from real link measurements and traffic is rerouted around affected links.

Sentinel OT unifies both into **one integrated prototype**: centralized authentication, RBAC + application firewall, virtual PLC monitoring, SQLite-backed SIEM correlation (`R1`, `R3`, `R5`), and measurement-driven adaptive wireless routing.

### Why Availability, Integrity, and Authentication Matter
- **Authentication** proves *who* is sending a command before any industrial action is evaluated.
- **Integrity** guarantees that safety parameters (like the PLC temperature threshold) cannot be altered by unauthorized roles or out-of-range values.
- **Availability** ensures sensor telemetry (such as `S1` temperature) keeps reaching the gateway even under wireless jamming via adaptive routing.

---

## Chapter 2 — Project Overview

- **Project Objective:** Build an integrated desktop prototype demonstrating Industrial SIEM correlation (`R1`, `R3`, `R5`), Role-Based Access Control (RBAC) for PLC operations, and closed-loop wireless anomaly detection and measurement-based adaptive rerouting.
- **Problem Statement:** Standard WSN jamming benchmarks assume the router magically knows the jammer's location, while standalone login/PLC demos lack network resilience. Sentinel OT connects security monitoring, access control, and observation-driven wireless resilience inside one cohesive SOC dashboard.
- **Main Contributions:**
  1. Centralized SQLite SIEM (`siem_server.py`) with event validation, idempotent deduplication, and `R1` correlation.
  2. Authenticated workstation, role-enforcing application firewall, virtual `PLC-01`, and `R3` correlation (`sentinel.py`).
  3. Observation-driven wireless security monitor (`wsn_security.py`) that calibrates on clean batches, probes links blindly (without seeing jammer settings), triggers `R5`, drives weighted Dijkstra rerouting, and verifies recovery before closing incidents.
  4. Headless background WSN integration (`wsn_worker.py`) controlled directly from the redesigned Sentinel OT dark SOC dashboard.
- **Scope & Actual Limitations:** Sentinel OT is an **application-level educational/research prototype**. All components run locally in Python; WSN RF links, jamming, and `PLC-01` are software simulations, not physical RF hardware or Modbus/TCP field devices.

---

## Chapter 3 — Complete System Architecture

```mermaid
flowchart LR
    UI["Sentinel OT Dashboard<br/>(sentinel.py · Tkinter/ttk)"]
    AUTH["Auth & Session Manager<br/>(PBKDF2 + 30m TTL)"]
    FW["Application Firewall & Virtual PLC-01<br/>(RBAC + Range Check + R3)"]
    SIEM["SIEM Engine & SQLite DB<br/>(siem_server.py · R1 + Persistence)"]
    WORKER["Headless WSN Worker<br/>(wsn_worker.py · Background Thread)"]
    MON["WSN Security Monitor<br/>(wsn_security.py · Probes + R5)"]
    SIM["Topology & Packet Engine<br/>(network.py + simulation.py)"]

    UI --> AUTH
    UI --> FW
    UI -->|"Start / Stop / Inject Jamming"| WORKER
    AUTH -->|"AUTH_SUCCESS / FAILED / LOGOUT"| SIEM
    FW -->|"COMMAND_* / PLC_* / R3 Incident"| SIEM
    WORKER --> SIM
    WORKER --> MON
    MON -->|"WSN_BASELINE / TELEMETRY / ANOMALY / R5"| SIEM
    SIEM -->|"1.5s Polling Read"| UI
```

### Module Responsibilities
- `sentinel.py`: Main SOC GUI, authentication, sessions, firewall RBAC, virtual PLC, `R3` correlation, and dashboard refresh loop.
- `siem_server.py`: SQLite schema (`events`, `incidents`), event validation, `ingest()` deduplication, `R1` correlation, and an optional standalone HTTP JSON API server (`127.0.0.1:8000`).
- `wsn_worker.py`: Thread-safe headless background runner managing topology generation, jamming state, and `Monitor` execution without opening a second GUI window.
- `wsn_security.py`: Link probe measurement adapter, baseline calibration, anomaly detection, `R5` incident lifecycle, estimated-graph builder, and recovery verifier.
- `network.py`: Deterministic connected mesh topology generator (`build_network`).
- `simulation.py`: Weighted multi-source Dijkstra routing (`get_routes`), jamming geometry (`jammer_centers`, `random_burst`, `jam_network`), and packet delivery simulation (`transmit`, `compare`).
- `main.py`: Legacy/developer standalone WSN 3-panel visualization GUI (preserved for offline developer analysis; **never** launched during normal Sentinel OT operation).

### Why Each Technology Was Selected
- **Python + Tkinter/ttk:** Zero-deployment native desktop GUI on Windows with standard-library reliability and no web server overhead.
- **SQLite (`sqlite3`):** Lightweight, ACID-compliant embedded relational database with zero external server setup, ideal for local SIEM persistence and structured correlation queries.
- **NetworkX:** Proven graph data structure and `nx.multi_source_dijkstra` implementation for shortest/lowest-cost path calculation across multiple gateways.

---

## Chapter 4 — Authentication and RBAC

Implemented in `sentinel.py`:

### Demonstration Accounts
Two accounts are initialized at startup for academic demonstration:
- `operator` (Role: `Operator`)
- `engineer` (Role: `Engineer`)  
*(Note: The demonstration passwords are defined in `sentinel.py` strictly for local prototype testing and are never stored in plaintext—they are salted and hashed in memory at initialization.)*

### Password Hashing, Salt, and PBKDF2
- **Salt:** Each account gets a unique 16-byte cryptographically random salt via `secrets.token_bytes(16)`. *(الـ Salt عبارة عن قيمة عشوائية بتتضاف على الباسورد قبل التشفير عشان حتى لو شخصين عندهم نفس الباسورد يطلع لهم Hash مختلف تماماً.)*
- **PBKDF2-HMAC-SHA256:** `password_hash(password, salt)` runs `hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200000)` — **200,000 iterations** to slow down offline brute-force guessing.
- **Constant-Time Verification:** `secrets.compare_digest(...)` prevents timing side-channel leaks during hash comparison.

### Session Management & Expiration
- On valid login, `session` stores `username`, `role`, a random UUID `session_id`, and `expires = time.monotonic() + 1800` (**30 minutes**).
- `time.monotonic()` is used instead of wall-clock time so system clock adjustments cannot extend or break session expiry. *(بنستخدم `time.monotonic()` عشان لو ساعة الويندوز اتغيرت مدة الجلسة متبوظش.)*
- `active_session()` checks `session is not None and time.monotonic() < session["expires"]`.
- Re-authenticating the already-active user does not create a duplicate login event. Logging into a different account calls `end_session()` first (`LOGOUT_SUCCESS`).

### Role-Based Access Control (RBAC)
Authorization is enforced in the backend function `industrial_command(action, value=None)` — **not** merely by hiding GUI buttons:
- **`READ`:** Permitted for both `Operator` and `Engineer`.
- **`WRITE`:** Permitted **only** when `session["role"] == "Engineer"`. Any `Operator` write attempt is denied by the firewall and triggers `R3`.

---

## Chapter 5 — Virtual PLC

Implemented in `sentinel.py` as `PLC = {"temperature": 65.0, "pressure": 3.2, "threshold": 80.0, "temperature_status": "local demo"}`.

- **Temperature (`°C`):** Starts at `65.0 °C` (`local demo`). When WSN monitoring runs and sensor `S1` delivers at least one application packet in a batch, `PLC["temperature"]` updates to the simulated reading `round(65 + 4 * math.sin(batch / 8), 2)` and status becomes `S1 live`. If packets stop arriving or telemetry is older than `4` seconds, status transitions to `S1 stale` while retaining the last delivered reading.
- **Pressure (`bar`):** Fixed virtual baseline `3.2 bar`.
- **Threshold (`°C`):** Safety setpoint initialized to `80.0 °C`.
- **Validation:** `industrial_command("WRITE", value)` enforces `isinstance(value, (int, float))` and `50 <= value <= 120`. Out-of-range or non-numeric values emit `INVALID_VALUE` (`warning`) and leave `PLC["threshold"]` unchanged.
- **Threshold Operations Difference (Important for Demos!):**
  - Clicking **`Write Threshold`** sends a fixed `WRITE 95` (`95.0 °C`) as the currently logged-in user (succeeds for Engineer, blocked for Operator).
  - Clicking **`Normal Test`** runs an automated Engineer scenario (`engineer` login → `READ` → `WRITE 85`), setting the threshold to `85.0 °C`.
  - Clicking **`Unauthorized Write`** authenticates as `operator` and attempts `WRITE 110`, which the firewall blocks so the threshold stays unchanged.

### Application Firewall Sequence
Every industrial command follows a strict audit trail:
1. `workstation` (`ENG-01`) emits `COMMAND_REQUEST` with `session_id` and `request_id`.
2. `firewall` (`FW-01`) checks RBAC:
   - If denied: emits `COMMAND_DENIED` (`high`) and calls `correlate_industrial(...)` (`R3`).
   - If allowed: emits `COMMAND_ALLOWED` (`info`) and forwards to `plc` (`PLC-01`), which emits `PLC_READ`, `PLC_WRITE`, or `INVALID_VALUE`.

---

## Chapter 6 — SIEM

Implemented in `siem_server.py` (database at `sentinel_data/security.db`).

### Database Schema
1. **`events` table:** `event_id` (PRIMARY KEY), `timestamp` (UTC ISO-8601), `received_at` (Unix float), `source`, `asset_id`, `event_type`, `username`, `severity` (`info`, `warning`, `high`, `critical`), `description`, `metadata` (JSON string).
2. **`incidents` table:** `incident_id` (PRIMARY KEY), `rule_id` (`R1`, `R3`, `R5`), `title`, `asset_id`, `username`, `severity`, `status`, `created_at` (UTC ISO-8601), `evidence` (JSON list of `event_id`s).

### Event Validation & Idempotent Deduplication
`siem.validate(event)` enforces required non-empty strings (`source`, `asset_id`, `event_type`), valid severity enum, JSON-dict metadata, and non-empty `username` for `AUTHENTICATION_FAILED`. `siem.ingest()` inserts with `ON CONFLICT(event_id) DO NOTHING`, so duplicate deliveries return `{"duplicate": True}` without re-running correlation.

### Active Incident Semantics
Sentinel OT considers an incident **active** when its status is in:
`('OPEN', 'RESPONDING', 'DEGRADED', 'PARTIAL')`.  
Completed/terminal states include `MITIGATED` (stabilized under ongoing interference), `RESOLVED` (cleared and verified), and `MONITORING_ENDED` (worker stopped before clearance).

### The Three Correlation Rules
| Rule | Trigger Condition | Source File | Severity | Deduplication |
|---|---|---|---|---|
| **R1** | `>= 5` `AUTHENTICATION_FAILED` events from `workstation` for the same `(asset_id, username)` within `30` seconds | `siem_server.py` (`correlate`) | `high` | Updates `evidence` on existing `OPEN` R1 for same asset & user |
| **R3** | Same `username` + `session_id` + `request_id` sequence: `AUTHENTICATION_SUCCESS` (within 1800s) `<=` `COMMAND_REQUEST` (within 30s) `<=` `COMMAND_DENIED` (`firewall`) | `sentinel.py` (`correlate_industrial`) | `high` | Updates `evidence` on existing `OPEN` R3 for `PLC-01` & user |
| **R5** | `>= 2` consecutive batches (`PERSISTENCE = 2`) where at least one link has observed PDR drop `>= 20` pp OR observed latency `> 2 × baseline_latency` | `wsn_security.py` (`Monitor.observe`) | `high` | Single incident per disruption episode updated via `ON CONFLICT(incident_id) DO UPDATE` |

---

## Chapter 7 — Wireless Network Simulation

Implemented in `network.py` and `simulation.py`.

### Network Topology (`network.py`)
- `build_network(sensor_count=20, gateway_count=1)` places nodes on a `100 × 100` coordinate grid using deterministic seed `random.Random(42)`.
- Gateways sit at fixed sites: `(50, 50)`, `(20, 20)`, `(80, 80)`, `(20, 80)`, `(80, 20)`.
- Two nodes connect with an undirected edge if their Euclidean distance satisfies `distance <= 40`.
- Clean edge attributes:
  - `latency = 5 + 0.2 * distance` (milliseconds)
  - `loss = 0.01` (1% baseline packet loss)
- Only fully connected graphs (`nx.is_connected(graph)`) are accepted.

### Jamming Models (`simulation.py`)
`jam_network(...)` marks any node within Euclidean radius `<= radius` of any active jammer center as `affected`. For every edge touching an affected node:
- `d['loss'] = max(d['loss'], intensity / 100)`
- `d['latency'] += delay`

Supported modes (`JAMMING_TYPES`):
1. **`Constant`:** Jammer stays fixed at the target node's coordinates (`targets`, e.g., `S13`).
2. **`Custom Case`:** Intermittent ON/OFF bursts driven deterministically by `random_burst(step, config)` (default `min_on=2, max_on=6, min_off=1, max_off=4, min_loss=47, max_loss=100`).
3. **`Mobile`:** Jammer moves horizontally back and forth across `[0, 100]` via `x_new = 100 - abs((x + 6 * step) % 200 - 100)`.

### Packet Delivery & PDR (`simulation.py`)
- **Path Delivery Probability:** For a route $P = (v_0, v_1, \dots, v_k)$:
  $$\text{path\_probability}(G, P) = \prod_{i=0}^{k-1} \left(1 - \text{loss}(v_i, v_{i+1})\right)$$
  *(يعني لو المسار فيه 3 وصلات، احتمالية وصول الباكيت هي حاصل ضرب احتمالية نجاح كل وصلة فيهم.)*
- **`transmit(graph, routes, seed, total_packets=1000)`:** Splits `total_packets` evenly across sensors (50 packets/sensor for 20 sensors), simulates each packet with `rng.random() < probability`, and computes overall **PDR** (`100 * received / total_packets`), packet loss, and average end-to-end latency over received packets.

---

## Chapter 8 — Detection and Monitoring

Implemented in `wsn_security.py` (`Monitor`).

### Why Observation-Driven Detection Matters
A naive simulator cheats by handing the jammer's exact coordinates and affected node list to the defense router. Sentinel OT **does not cheat**: `Monitor` only receives probe outcomes from `probe(actual_graph, seed)` and never reads jammer settings. *(المراقب مش عارف مكان التشويش مسبقاً؛ هو بيقيس كل وصلة بنفسه عن طريق الـ Probes ويكتشف الخلل من القياسات الحقيقية فقط.)*

### Exact Constants & Logic
1. **Baseline Calibration (`CALIBRATION_BATCHES = 5`):** Before monitoring interference, `Monitor.__init__` runs 5 clean probe batches (`40` probes per undirected link per batch) and 5 clean application transmission batches to record per-link baseline PDR (`baseline[key]['pdr']`), per-link baseline latency (`baseline[key]['latency']`), network `base_pdr`, and `base_latency`. Emits `WSN_BASELINE`.
2. **Per-Batch Link Probing (`PROBES_PER_LINK = 40`):** Every batch sends 40 simulated probes on every undirected edge and records `received` and `latency`.
3. **Link Anomaly Rule (`anomalies(readings, baseline)`):** A link is flagged abnormal if EITHER:
   - Observed link PDR drop $\ge 20$ percentage points: `base['pdr'] - 100 * received / sent >= 20`, OR
   - Observed latency $> 2 \times \text{base['latency']}$.
4. **Persistence Checking (`PERSISTENCE = 2`):**
   - Batch 1 with abnormal links: `bad_streak = 1` → state is `OBSERVING` (**no R5 incident yet**, preventing false alarms from single-batch random packet jitter).
   - Batch 2 consecutive with abnormal links: `bad_streak = 2 >= PERSISTENCE` → triggers `WSN_ANOMALY`, opens `R5` incident (`OPEN`), enables adaptive routing (`WSN_RESPONSE`), and updates `R5` to `RESPONDING`.

---

## Chapter 9 — Adaptive Routing and Resilience

Implemented in `simulation.py` (`get_routes`) and `wsn_security.py` (`estimated_graph`, `Monitor.observe`).

### Estimated Graph Construction
When anomalies occur, `estimated_graph(topology, readings, baseline)` builds a routing graph strictly from probe observations:
- `g[a][b]['loss'] = 1 - r['received'] / r['sent']`
- `g[a][b]['latency'] = r['latency'] if r['latency'] is not None else baseline[key]['latency']`

### Multi-Source Weighted Dijkstra (`get_routes(graph, defense=True)`)
1. **Dead-Link Removal:** When `defense=True`, all edges with observed `loss >= 1` (100% packet loss) are removed from the routing graph.
2. **Combined Edge Cost Formula:**
   $$\text{weight}(a, b) = \text{latency}(a, b) + 200 \times \text{loss}(a, b)$$
   *(الوزن بيجمع التأخير الزمني + عقوبة كبيرة `200 × نسبة الفقد` عشان الخوارزمية تهرب من الوصلات اللي فيها تشويش حتى لو أقصر.)*
   - Under normal routing (`defense=False`), `weight(a, b) = latency(a, b)` (pure minimum latency).
3. **Multi-Source Shortest Paths:** `nx.multi_source_dijkstra(routing, gateways, weight=weight)` computes the lowest-cost path from every sensor to the nearest reachable gateway simultaneously.

### Blocked Paths & Gateway Isolation
- If a sensor sits directly inside a 100% jamming radius (e.g., `S13`), all of its incident edges are removed (`loss >= 1`), so its path becomes `None` (`no_path` increments), while neighboring sensors reroute around it (`rerouted > 0`).
- If the **sole gateway** is completely jammed at 100% loss, all 20 sensors have `path = None` (`no_path = 20`, `PDR = 0.0%`), and the system honestly reports `DEGRADED` rather than faking recovery.
- With **multiple gateways** (e.g., 2 gateways), jamming `Gateway` causes sensors to automatically reroute to `Gateway2` (`rerouted = 15`, restoring PDR from `24.8%` to `97.9%` in our QA test!).

### Measured Recovery Verification (`RECOVERY_BATCHES = 2`)
Recovery is **measured**, never assumed immediately after switching routes. A batch is considered `healthy` iff:
- `result['pdr'] >= self.base_pdr - 5`, AND
- `result['latency'] is not None`, AND
- `self.base_latency is None or result['latency'] <= 2 * self.base_latency`.

State transitions while `self.active` is `True`:
- `good_streak >= 2` and abnormal links still exist → **`MITIGATED`** (adaptive routing successfully bypassed interference).
- `good_streak >= 2` and no abnormal links exist → **`RESOLVED`** (interference cleared; defense turns off and incident closes; next clean batch returns to **`NORMAL`**).
- `good_streak < 2` and `result['pdr'] > reference['pdr'] + 1` → **`PARTIAL`** (adaptive routing measurably outperforms unprotected routing, though some nodes remain impacted).
- Otherwise → **`DEGRADED`**.

---

## Chapter 10 — Complete Operational Workflows

1. **Normal Startup:** `sentinel.py` initializes SQLite (`siem.initialize()`), applies dark theme, displays `SIEM ONLINE`, `WSN STANDBY`, `UNAUTHENTICATED`, `PLC LOCAL DEMO`, and starts 1.5s incremental table polling.
2. **User Authentication:** User selects `operator` or `engineer`, enters password, presses Login/Enter → PBKDF2 hash compared via `compare_digest` → creates 30-min session → emits `AUTHENTICATION_SUCCESS` → collapses login form into Active Session view.
3. **PLC Read:** `COMMAND_REQUEST` → firewall permits (`COMMAND_ALLOWED`) → `PLC_READ` → displays temperature and pressure.
4. **Authorized PLC Write (Engineer):** `COMMAND_REQUEST` → firewall permits (`COMMAND_ALLOWED`) → PLC validates `50 <= 95 <= 120` → updates threshold to `95.0 °C` → emits `PLC_WRITE`.
5. **Unauthorized PLC Write (Operator):** `COMMAND_REQUEST` → firewall blocks (`COMMAND_DENIED`, `high`) → calls `correlate_industrial` → creates/updates `R3` incident (`OPEN`) → threshold unchanged.
6. **R1 Failed Login Detection:** 5 invalid password checks within 30s → `siem_server.correlate()` counts 5 `AUTHENTICATION_FAILED` rows → creates `R1` incident (`high`, `OPEN`).
7. **R3 Correlation:** Matches `AUTHENTICATION_SUCCESS` + `COMMAND_REQUEST` + `COMMAND_DENIED` sharing `username`, `session_id`, and `request_id` in chronological order.
8. **WSN Monitoring Startup:** Clicking **`Start WSN Monitoring`** starts `WSNBackgroundWorker` daemon thread (no second GUI window) → `STARTING` → builds 20-sensor/1-gateway topology.
9. **Baseline Calibration:** Worker enters `CALIBRATING`, instantiates `Monitor` (5 clean batches), emits `WSN_BASELINE`, then enters `MONITORING` (`NORMAL`, `S1 LIVE`).
10. **Wireless Anomaly Detection:** Clicking **`Inject Jamming`** applies `Constant` jamming (`S13`, `r=12`, `100%` loss, `+120ms` delay) → Batch 1 flags 10 abnormal links (`OBSERVING` / `ANOMALY`, no R5 yet).
11. **R5 Incident Generation:** Batch 2 confirms `bad_streak == 2` → emits `WSN_ANOMALY` (`high`) → inserts `R5` incident (`OPEN`) → emits `WSN_RESPONSE` → updates `R5` to `RESPONDING`.
12. **Adaptive Routing:** `Monitor` builds `estimated_graph` from probes, runs weighted multi-source Dijkstra (`defense=True`), reroutes affected sensors around jammed links, and restores S1 telemetry (`S1 LIVE`).
13. **Recovery Verification:** Clicking **`Clear Jamming`** restores the clean graph → after `2` consecutive `healthy` batches (`RECOVERY_BATCHES = 2`), `Monitor` emits `WSN_RECOVERY_STATUS` (`RESOLVED`), closes `R5` as `RESOLVED`, and returns to `NORMAL`.
14. **Monitoring Shutdown:** Clicking **`Stop WSN Monitoring`** (or closing Sentinel OT) signals `_stop_event`, calls `monitor.finish()` (marking any active R5 `MONITORING_ENDED` and emitting `WSN_MONITOR_STOPPED`), joins the worker thread cleanly, sets status to `STANDBY` and PLC to `S1 STALE`.

---

## Chapter 11 — Technologies and Source Code

| File | Key Symbols & Responsibilities |
|---|---|
| [sentinel.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/sentinel.py) | `password_hash`, `authenticate`, `active_session`, `end_session`, `industrial_command`, `correlate_industrial` (R3), `configure_styles`, `SentinelDashboard` (UI, incremental `_sync_table`, WSN lifecycle controls) |
| [siem_server.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/siem_server.py) | `connect`, `initialize`, `validate`, `correlate` (R1), `ingest`, `Handler` (optional HTTP server) |
| [wsn_worker.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/wsn_worker.py) | `WSNBackgroundWorker` (`start`, `stop`, `set_jamming`, `status_snapshot`, `_run`) — headless background thread integrating WSN monitoring into Sentinel OT |
| [wsn_security.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/wsn_security.py) | `probe`, `estimated_graph`, `anomalies`, `Monitor` (`__init__`, `emit`, `save_incident`, `observe`, `finish`) |
| [network.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/network.py) | `build_network(sensor_count, gateway_count)` — deterministic connected mesh graph |
| [simulation.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/simulation.py) | `get_routes`, `random_burst`, `jammer_centers`, `jam_network`, `path_probability`, `transmit`, `compare` |
| [main.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/main.py) | Standalone 3-panel WSN developer/comparison lab (not used in normal Sentinel OT workflow) |

---

## Chapter 12 — Actual Versus Simulated Components

| Component | Classification | Truthful Description |
|---|---|---|
| PBKDF2-HMAC-SHA256 Auth & Sessions | **Actual Software Implementation** | Real cryptographic hashing (`hashlib.pbkdf2_hmac`), random salts, constant-time comparison, monotonic expiry |
| RBAC & Application Firewall | **Actual Software Implementation** | Real backend role checks enforcing Operator vs Engineer permissions before PLC actions |
| SQLite SIEM & R1 / R3 / R5 Engines | **Actual Software Implementation** | Real persistent SQLite database, strict event validation, deduplication, and multi-event correlation queries |
| Measurement-Based Weighted Dijkstra | **Actual Algorithm** | Real `networkx.multi_source_dijkstra` operating solely on observed probe statistics |
| `PLC-01` (Temperature, Pressure, Threshold) | **Virtual / Simulated Device** | In-memory Python dictionary (`PLC`); not a physical Siemens/Allen-Bradley PLC or Modbus TCP server |
| Wireless Mesh, RF Links & Jamming | **Simulated Infrastructure & Attack** | Graph edges with modeled packet loss/latency and geometric jamming radius; not real IEEE 802.15.4 / RF hardware |
| Link Probes & `S1` Temperature | **Simulated Telemetry** | Bernoulli packet draws from simulated edge probabilities; `S1` temperature follows `65 + 4·sin(batch/8)` |
| External VPN / Active Directory / IDS | **Not Integrated** | Local single-host prototype; no remote network agents or external SIEM forwarding active by default |

---

## Chapter 13 — Limitations and Future Work

### Current Limitations (Grounded in Source Code)
1. **Local Single-Host Prototype:** All modules run on one workstation sharing a local SQLite database rather than distributed network hosts communicating over TLS.
2. **Simulated Physical Layer:** Wireless propagation, jamming, and `PLC-01` are software models; real RF interference includes multipath fading, SNR/RSSI variation, and protocol timing constraints.
3. **In-Memory Demo Credentials:** The two demonstration accounts are initialized in `sentinel.py` rather than stored in an external identity provider or persistent user store.
4. **Fixed Correlation Rule Set:** Implements `R1`, `R3`, and `R5`; does not include deep packet inspection, Modbus protocol parsing, or multi-stage lateral movement rules.
5. **Single-Gateway Single Point of Failure:** With 1 gateway, jamming the gateway itself causes unavoidable `DEGRADED` (`0%` PDR) because no alternate gateway exists.

### Future Work (Proposed — Not Currently Implemented)
- Add TLS-authenticated remote event ingestion using the HTTP API already scaffolded in `siem_server.py`.
- Integrate real Modbus/TCP or OPC UA PLC simulators/hardware.
- Support live topology & jamming-mode configuration controls directly inside Sentinel OT's settings panel.
- Add incident acknowledgement/triage notes and CSV/PDF audit export directly from the Sentinel OT dashboard.

---

## Chapter 14 — Viva Preparation (32 Questions & Reasoning-Based Answers)

1. **Q: What problem does Sentinel OT solve?**  
   **A:** Industrial OT environments face both unauthorized access/command abuse (compromising integrity) and wireless jamming (compromising availability). Sentinel OT integrates access control, SIEM correlation (`R1`, `R3`, `R5`), and measurement-based adaptive routing into a single SOC console.

2. **Q: Why is Availability often prioritized over Confidentiality in OT?**  
   **A:** Losing live visibility or halting a physical process (like a boiler or turbine) can cause immediate equipment damage or safety hazards, whereas an industrial temperature reading is less sensitive than personal banking data.

3. **Q: Why did you keep Tkinter + SQLite instead of rebuilding as a web app?**  
   **A:** Desktop Tkinter + SQLite requires zero external servers, runs reliably offline on Windows with minimal dependencies, and keeps the focus on security logic and SIEM correlation rather than web infrastructure overhead.

4. **Q: Why is SQLite appropriate here, and when would you replace it?**  
   **A:** SQLite provides full SQL queries, ACID transactions, and primary-key deduplication with zero configuration—ideal for a single-host prototype. In a large production plant with thousands of events/second across multiple subnets, you would migrate to a distributed SIEM store (e.g., PostgreSQL/TimescaleDB or Elasticsearch).

5. **Q: Why do we use PBKDF2-HMAC-SHA256 with 200,000 iterations instead of plain SHA-256?**  
   **A:** Plain SHA-256 is designed to be fast, letting attackers test billions of guesses per second. PBKDF2 intentionally adds computational work (200,000 rounds) plus a unique 16-byte random salt per user, defeating rainbow tables and slowing brute-force attacks.

6. **Q: Why does `authenticate()` use `secrets.compare_digest()`?**  
   **A:** Standard `==` string/byte comparison stops at the first mismatching byte, leaking timing information. `compare_digest()` runs in constant time to prevent timing side-channel attacks.

7. **Q: Why does session expiration use `time.monotonic()` instead of `time.time()`?**  
   **A:** `time.time()` can jump backward or forward if the OS clock or NTP changes, which could artificially extend or prematurely expire a session. `time.monotonic()` strictly advances forward.

8. **Q: How is RBAC enforced—only in the GUI or in the backend?**  
   **A:** Strictly in the backend inside `industrial_command()`. Even if someone calls `industrial_command("WRITE", 95)` directly from Python while logged in as `operator`, the firewall check blocks it, emits `COMMAND_DENIED`, and triggers `R3`.

9. **Q: Why does `Write Threshold` write `95 °C` while `Normal Test` writes `85 °C`?**  
   **A:** They serve two distinct roles: `Write Threshold` tests a direct manual PLC write (`95 °C`) under whichever account is currently signed in, while `Normal Test` runs an end-to-end authorized Engineer baseline sequence (`engineer` login → `READ` → `WRITE 85`) to demonstrate legitimate industrial activity.

10. **Q: What prevents an Engineer from setting a dangerous threshold like `500 °C` or `-10 °C`?**  
    **A:** Defense in depth: even after passing authentication and firewall RBAC, `PLC-01` validates `50 <= value <= 120` and checks numeric type, emitting `INVALID_VALUE` and rejecting out-of-range inputs without mutating state.

11. **Q: How does Rule R1 work?**  
    **A:** In `siem_server.correlate()`, every `AUTHENTICATION_FAILED` from `workstation` queries the past `30` seconds for the same `(asset_id, username)`. At `>= 5` failures, it raises a `high` severity `OPEN` incident (`R1`), or appends evidence to an existing `OPEN` `R1` incident for that user/asset.

12. **Q: Why does R1 deduplicate incidents instead of creating a new incident on the 6th, 7th, and 8th failures?**  
    **A:** Alert fatigue. One brute-force burst against `operator` on `ENG-01` is one ongoing incident with growing evidence, not ten separate tickets cluttering the SOC queue.

13. **Q: How does Rule R3 correlate events across components?**  
    **A:** `correlate_industrial()` links three distinct events (`AUTHENTICATION_SUCCESS` from `workstation`, `COMMAND_REQUEST` from `workstation`, and `COMMAND_DENIED` from `firewall`) using matching `username`, `session_id`, and `request_id` in chronological order (`login <= request <= denial`) within 30s of the command and 1800s of login.

14. **Q: Why does an authorized Engineer write NOT trigger R3?**  
    **A:** Because the firewall emits `COMMAND_ALLOWED` instead of `COMMAND_DENIED`, so `correlate_industrial()` is never triggered and no denial evidence exists.

15. **Q: How does event ingestion handle duplicate event IDs?**  
    **A:** `events.event_id` is a `PRIMARY KEY` and `siem.ingest()` uses `ON CONFLICT(event_id) DO NOTHING`. If `rowcount == 0`, ingestion returns `duplicate=True` immediately without re-running correlation.

16. **Q: Why is the KPI called `ACTIVE INCIDENTS` instead of `OPEN INCIDENTS`?**  
    **A:** Because the SQL query counts four active lifecycle statuses (`OPEN`, `RESPONDING`, `DEGRADED`, `PARTIAL`). Calling it `ACTIVE INCIDENTS` accurately reflects that an incident currently in `RESPONDING` or `PARTIAL` recovery still requires operator attention.

17. **Q: How does the WSN monitor detect jamming without cheating?**  
    **A:** `wsn_security.Monitor` never receives jammer coordinates, radius, or affected node lists. It only calls `probe(actual_graph, seed)` to send 40 simulated probes per undirected edge and compares observed link PDR and latency against its own 5-batch clean calibration baseline.

18. **Q: Why does baseline calibration run 5 clean batches first?**  
    **A:** Because even a clean network has 1% baseline link loss and stochastic variation. Averaging 5 batches (`5 × 40 = 200` probes per link) produces a stable per-link PDR and latency reference before evaluating anomalies.

19. **Q: What are the exact anomaly thresholds for a wireless link?**  
    **A:** A link is flagged abnormal if observed link PDR drops by `>= 20` percentage points below its calibrated baseline OR observed latency exceeds `2 ×` its calibrated baseline latency.

20. **Q: Why require 2 consecutive abnormal batches (`PERSISTENCE = 2`) before triggering R5?**  
    **A:** To suppress false positives from transient 1-batch interference or random packet jitter. Batch 1 transitions to `OBSERVING`; only if the anomaly persists in Batch 2 does `Monitor` fire `WSN_ANOMALY`, create `R5`, and activate rerouting.

21. **Q: Explain the weighted Dijkstra routing formula.**  
    **A:** When `defense=True`, edges with `loss >= 1` (100% loss) are removed, and remaining edges use `weight = latency + 200 * loss`. Adding `200 * loss` heavily penalizes lossy links relative to normal ~10–15ms link latencies, steering traffic onto clean alternate hops.

22. **Q: Why use `multi_source_dijkstra` instead of single-source Dijkstra?**  
    **A:** Because a WSN can have 1 to 5 gateways (`Gateway`, `Gateway2`, ...). Multi-source Dijkstra computes the lowest-cost path from every sensor to whichever reachable gateway has the lowest total path cost in one pass.

23. **Q: What happens if a sensor is directly inside a 100% jamming zone?**  
    **A:** All edges incident to that sensor experience `loss = 1.0` and are removed during defense routing, so that specific sensor has `path = None` (`blocked`). However, upstream sensors that previously routed *through* it successfully reroute around it, raising overall network PDR (e.g., from `73.9%` to `93.5%`).

24. **Q: What happens when the sole gateway is jammed at 100% loss?**  
    **A:** All edges to `Gateway` are unusable, so all 20 sensors have `no_path = 20`, operational PDR drops to `0.0%`, S1 becomes stale, and `Monitor` honestly reports `DEGRADED`. Adding a second gateway eliminates this single point of failure (our test showed PDR recovering from `24.8%` to `97.9%` across 15 rerouted sensors).

25. **Q: How is recovery verified instead of assumed?**  
    **A:** After enabling Dijkstra rerouting, `Monitor` measures actual packet delivery on every batch. A batch is `healthy` only if `PDR >= base_pdr - 5` and `latency <= 2 * base_latency`. Only after `RECOVERY_BATCHES = 2` consecutive healthy batches does it declare `MITIGATED` (if interference persists) or `RESOLVED` (if interference cleared).

26. **Q: What is the difference between `PARTIAL`, `MITIGATED`, `DEGRADED`, and `RESOLVED`?**  
    **A:** `PARTIAL`: defense improves PDR over unprotected routing (`> unprotected + 1`) but hasn't met full healthy baseline for 2 batches. `MITIGATED`: healthy baseline met for 2 consecutive batches while jamming still exists. `DEGRADED`: defense cannot improve over unprotected routing (e.g., gateway isolated). `RESOLVED`: jamming cleared and healthy baseline confirmed for 2 batches, closing the R5 incident.

27. **Q: How is `S1` temperature connected to the virtual PLC, and what does `S1 STALE` mean?**  
    **A:** In every monitored batch, `S1` carries a simulated temperature reading `65 + 4·sin(batch/8)`. `PLC["temperature"]` updates *only* when at least one `S1` packet is delivered (`reading_delivered == True`). If `S1` packets fail or telemetry is older than 4 seconds, the PLC keeps the last value and flags `S1 STALE` so operators never mistake stale data for live measurements.

28. **Q: How did you integrate WSN monitoring without opening a second GUI window or freezing Tkinter?**  
    **A:** `wsn_worker.py` runs `build_network`, `simulation`, and `wsn_security.Monitor` inside a daemon background thread (`WSNBackgroundWorker`). It never touches Tk widgets directly; it writes telemetry to SQLite and exposes a lock-protected `status_snapshot()`, which the main Tkinter thread reads safely every 1.5 seconds.

29. **Q: Why does the dashboard synchronize tables incrementally instead of clearing and reinserting all rows?**  
    **A:** Deleting and reinserting 200 rows every 1.5 seconds causes flicker and wipes out the analyst's selected row and scroll position. Using database `event_id`/`incident_id` as stable Treeview IDs lets Sentinel OT insert only new items, update changed items in place, and preserve selection and scroll offsets.

30. **Q: What happens if you close Sentinel OT while WSN monitoring is active?**  
    **A:** `close_app()` cancels the scheduled refresh timer, signals `_stop_event` on `WSNBackgroundWorker`, waits for the thread to execute `monitor.finish()` (emitting `WSN_MONITOR_STOPPED` and marking any open `R5` incident `MONITORING_ENDED`), and exits cleanly with zero orphan threads or processes.

31. **Q: What is genuinely novel or valuable about this integration?**  
    **A:** Rather than treating cybersecurity access control and wireless network resilience as separate classroom exercises, Sentinel OT correlates workstation/PLC security events and blind measurement-driven wireless anomaly recovery in one unified SQLite SIEM and SOC workflow.

32. **Q: What would be required to deploy Sentinel OT in a real industrial plant?**  
    **A:** Replacing the virtual PLC with authenticated industrial protocols (e.g., OPC UA with X.509 certificates or network-segmented Modbus/TCP monitoring), replacing simulated probes with real WSN gateway telemetry/RSSI/LQI collectors, hardening identity storage (LDAP/Active Directory + MFA), adding encrypted remote SIEM transport (mTLS), and conducting thorough safety/availability testing before enabling automated rerouting.
