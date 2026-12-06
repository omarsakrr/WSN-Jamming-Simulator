# Sentinel OT — Quality Assurance & Test Report

**Project:** Sentinel OT — Industrial SIEM and Network Resilience  
**Git Branch:** `ui-redesign`  
**Test Execution Date:** 2026-12-06  
**Workspace:** `D:\UNI\Year 4\Semester 7\Cyber Physical Systems Security\Sentinel-OT`

---

## 1. Testing Environment

- **Operating System:** Windows (64-bit) with desktop DPI scaling enabled
- **Python Interpreter:** `.\.venv\Scripts\python.exe` — Python `3.12.10` (64-bit, MSC v.1943)
- **Tkinter / Tk Version:** `8.6.15`
- **Installed Dependencies (`requirements.txt` + transitive):**
  - `networkx 3.7`
  - `matplotlib 3.11.2`
  - `numpy 2.5.5`
  - `pillow 13.0.0` (used only by external test screenshot harness; zero runtime dependency added to Sentinel OT)
- **New Runtime Dependencies Added:** None

---

## 2. Database Isolation & Integrity Proof

All tests redirected `siem_server.DATA`, `siem_server.DB`, and `siem_server.KEY` to fresh temporary directories (`tempfile.mkdtemp(prefix="sentinel_qa_...")`), cleaned up after execution. The existing production/demo database (`sentinel_data/security.db`) was never written to or reset.

| Check | Before Test Suite | After Test Suite | Status |
|---|---|---|---|
| File Size (`sentinel_data/security.db`) | `20480` bytes | `20480` bytes | **PASS** |
| SHA-256 Digest | `eb7c004dd84a1f16dc95b693d907182992c4d9012b91f4ea1573d27092895bcf` | `eb7c004dd84a1f16dc95b693d907182992c4d9012b91f4ea1573d27092895bcf` | **PASS** |

---

## 3. Test Methodology & Execution Categories

Tests are strictly classified by how they were executed:
- **Automated (Unit / Backend):** Direct programmatic assertions against `sentinel.py`, `siem_server.py`, `wsn_worker.py`.
- **Headless Integration:** Full end-to-end `network.py` + `simulation.py` + `wsn_security.py` + `siem_server.py` pipeline runs against isolated SQLite DBs.
- **Automated GUI:** Live Tkinter `SentinelDashboard` instantiated on Windows, programmatically invoking login, scenarios, WSN background worker controls, filters, resizing, geometry verification, and Win32 `PrintWindow` screenshot capture.
- **Manual:** Interactive human mouse/keyboard walkthrough — explicitly marked **NOT EXECUTED (Manual)** below; no manual check is claimed as passed.

---

## 4. Complete Functional Test Matrix

| ID | Category | Test Case | Execution Type | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|---|
| COMP-01 | Syntax | `py_compile` across all 8 modules (`sentinel.py`, `wsn_worker.py`, `wsn_visualizer.py`, `wsn_security.py`, `siem_server.py`, `main.py`, `simulation.py`, `network.py`) | Automated | Exit code 0 | Exit code 0 | **PASS** |
| A-01 | Startup | Launch `SentinelDashboard`, connect SQLite, verify `SIEM ONLINE`, `WSN STANDBY` (no fake PDR), `PLC LOCAL DEMO`, 0 extra Toplevel windows | Automated GUI | Clean single window, real standby state | Verified (`SIEM ONLINE`, `STANDBY`, `LOCAL DEMO`, 0 extra windows) | **PASS** |
| A-02 | Shutdown | Close dashboard while `WSNBackgroundWorker` is actively running | Automated GUI | Worker stops gracefully, 0 orphan `SentinelWSNWorker` threads | Worker joined cleanly, 0 live worker threads | **PASS** |
| B-01 | Auth | Valid Operator & Engineer login, invalid password, unknown user, password masking (`show="*"`), Enter-key login | Automated + GUI | Valid logins succeed & collapse login form; invalid/unknown rejected & logged | Verified (`<Return>` logs in Engineer, countdown `29m 59s`, login form collapses) | **PASS** |
| B-02 | Session | Logout invalidates session, restores login form; expired monotonic timestamp (`expires < now`) blocks commands | Automated + GUI | `LOGOUT_SUCCESS` logged; expired session rejected (`Login required.`) | Verified | **PASS** |
| C-01 | RBAC | Operator `READ` allowed, Operator `WRITE` denied in backend (`industrial_command`), Engineer `READ` & `WRITE` allowed | Automated | Backend firewall blocks Operator write & logs `COMMAND_DENIED` | Verified (`Operator` blocked at backend; `Engineer` permitted) | **PASS** |
| D-01 | Virtual PLC | Engineer write fixed `95 °C`, boundaries `50.0` & `120.0`, invalid `49.9`, `120.1`, `"abc"`, `None`, pressure display, S1 live/stale/local demo | Automated + GUI | Valid range updates threshold; invalid emits `INVALID_VALUE` without mutating threshold; S1 transitions accurate | Verified (`50.0`/`120.0`/`95.0` accepted; `49.9`/`120.1`/`"abc"`/`None` rejected) | **PASS** |
| E-01 | Rule R1 | 4 failed logins (no R1), 5th failed login (R1 `high`/`OPEN`), 6th deduplicated, distinct user/asset isolated, >30s window ignored | Automated | Exact threshold = 5 within 30s per `(asset, user)`; deduplicated evidence | Verified (4=0 R1; 5=1 R1; 6th evidence len=6; >30s window=0 R1) | **PASS** |
| F-01 | Rule R3 | Login → Request → Firewall Denial → R3 (`high`/`OPEN`), deduplication on repeat denial, Engineer writes create no R3, duplicate `event_id` ignored, mismatched `request_id` ignored | Automated | Exact chronological correlation on `(username, session_id, request_id)` | Verified (1 deduplicated R3 with 5 unique evidence IDs; 0 R3 for Engineer; duplicate `ingest` returned `duplicate=True`) | **PASS** |
| G-01 | Rule R5 | 5 calibration batches, 40 probes/link, latency `>2x` anomaly check, single-batch transient ignored, 2-batch persistence triggers R5 + weighted Dijkstra, gateway isolation `DEGRADED`, 2-batch `RESOLVED`, `finish()` → `MONITORING_ENDED` | Headless Integration | Calibration `98.4%` PDR; transient filtered; persistent R5 reroutes 6 sensors (`74.4%`→`94.1%`); recovery verified in 2 batches; sole gateway `DEGRADED` (`0.0%`, 20 no-path) | Verified exactly as expected | **PASS** |
| H-01 | WSN Modes | All 10 real simulation modes & topologies (detailed in Section 5 below) | Headless Integration | Measured PDR, loss, latency, affected nodes, rerouting, recovery states | All 10 modes executed & measured | **PASS** |
| I-01 | Scenarios | Dashboard `Normal Test` (`85.0 °C`), `Failed Login Test` (`R1`), `Unauthorized Write` (`110` blocked, threshold stays `85.0 °C`, `R3`) | Automated GUI | Exact event sequences, preserved PLC threshold on denial, `R1` + `R3` visible | Verified | **PASS** |
| J-01 | WSN Worker | Headless `Start WSN Monitoring`, duplicate start rejected, `MONITORING (NORMAL)` + `S1 LIVE`, `Inject Jamming` → `ANOMALY` (`S1 STALE`) → `PARTIAL` (`R5`, `S1 LIVE`), `Clear Jamming` → `RESOLVED`, `Stop WSN Monitoring` → `STANDBY` (`S1 STALE`), restart, and unexpected worker error → `ERROR` | Automated GUI + Automated | Single window throughout; accurate real states; clean error capture | Verified (`anomaly_captured=True`, `PARTIAL · 93.3%`, `RESOLVED`, `STANDBY`, `ERROR` on invalid sensor count) | **PASS** |
| J-02 | Tables & Errors | Incremental Treeview sync (0 full deletes/rebuilds), selection preserved, Search + `ALL/INFO/WARNING/HIGH/CRITICAL` filters, empty-state overlay, DB error state (`SIEM ERROR`) + recovery (`SIEM ONLINE`) | Automated GUI | 0 full clears; selection intact; empty & error states visible | Verified | **PASS** |
| K-01 | Responsive UI | Geometry verification at `1020×680`, `1200×800`, and `1600×900` + visual screenshot inspection | Automated GUI | Zero clipped controls, zero overlapping cards, table height >= 180px at `1200×800` & `1600×900` | Verified across all 3 sizes + 8 inspected screenshots | **PASS** |
| L-01 | DB Integrity | Production/demo `sentinel_data/security.db` SHA-256 unchanged | Automated | Byte-for-byte identical | Verified unchanged across all isolated runs | **PASS** |
| VIS-01..20 | Live WSN Visualizer | 20-point automated GUI & integration suite (`test_wsn_visualizer.py`): STANDBY open (no fake zeros), 21-node topology, live start & calibration, SQLite KPI parity, jamming/R5/rerouting (`S1: S1→S13→GW` → `S1→S16→GW`, 7 rerouted, `S13` no-path), recovery (`RESOLVED`), STANDBY/STALE on stop, singleton focus & close/reopen without stopping worker, 0 duplicate SIEM events/incidents across 10 refreshes, resizing (`1060×700`/`1200×800`/`1600×900`), zoom/pan/reset, 4 tabs, main dashboard responsiveness, 0 orphan threads on close | Automated GUI + Integration | All 20 visualizer & single-source-of-truth checks pass | **20/20 PASS** (`events 18==18`, `incidents 1==1`, `orphan_threads=0`) | **PASS** |
| M-01 | Manual UX | Human mouse scrolling, drag-resizing, and live manual presentation click-through | Manual | Smooth interactive responsiveness | Not executed by human operator in this automated run | **BLOCKED (Manual)** |

---

## 5. WSN Simulation Modes — Observed Measurements (`H-01`)

All modes were executed headlessly via `network.build_network`, `simulation.py`, and `wsn_security.Monitor` (`1000` packets/batch, `40` probes/link, `5` calibration batches):

| Scenario / Mode | Topology | Jammer Config | Op PDR (%) | Unprot PDR (%) | Lost | Latency (ms) | Affected Nodes | Bad Links | Rerouted | Blocked (No Path) | Final State | Observed State Sequence |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| Normal (Baseline) | 20s, 1gw | Intensity 0% | 98.3 | 98.3 | 17 | 16.97 | 0 | 0 | 0 | 0 | `NORMAL` | `NORMAL → NORMAL → NORMAL` |
| Constant Jamming (65%) | 20s, 1gw | `S13`, r=12, 65%, +120ms | 94.9 | 77.6 | 51 | 19.97 | 1 | 10 | 7 | 0 | `MITIGATED` | `OBSERVING → PARTIAL → MITIGATED → MITIGATED` |
| Constant Jamming (100%) | 20s, 1gw | `S13`, r=12, 100%, +120ms | 93.5 | 73.9 | 65 | 18.30 | 1 | 10 | 7 | 1 | `PARTIAL` | `OBSERVING → PARTIAL → PARTIAL → PARTIAL` |
| Custom Case (Intermittent Burst) | 20s, 1gw | `S13`, r=12, `(2,6,1,4,47,100)` | 94.7 | 77.6 | 53 | 20.25 | 1 | 10 | 6 | 0 | `MITIGATED` | `OBSERVING → PARTIAL → RESOLVED → NORMAL → NORMAL → OBSERVING → PARTIAL → MITIGATED` |
| Mobile Jamming | 20s, 1gw | `S13`, r=12, 100%, +120ms | 94.0 | 94.0 | 60 | 16.94 | 1 | 6 | 2 | 1 | `MITIGATED` | `OBSERVING → PARTIAL → PARTIAL → DEGRADED → MITIGATED` |
| High Radius | 20s, 1gw | `S13`, r=25, 100%, +120ms | 73.9 | 64.3 | 261 | 18.39 | 5 | 29 | 5 | 5 | `PARTIAL` | `OBSERVING → PARTIAL → PARTIAL → PARTIAL` |
| Multi-Target | 20s, 1gw | `S13 + S5`, r=12, 100%, +120ms | 83.9 | 73.9 | 161 | 17.11 | 3 | 18 | 5 | 3 | `PARTIAL` | `OBSERVING → PARTIAL → PARTIAL → PARTIAL` |
| Multi-Gateway Failover | 20s, 2gw | `Gateway`, r=12, 100%, +120ms | **97.9** | **24.8** | 21 | 23.44 | 1 | 8 | 15 | 0 | `MITIGATED` | `OBSERVING → PARTIAL → MITIGATED → MITIGATED` |
| Sole Gateway Isolation | 20s, 1gw | `Gateway`, r=12, 100%, +120ms | **0.0** | **0.0** | 1000 | N/A | 1 | 8 | 0 | 20 | `DEGRADED` | `OBSERVING → DEGRADED → DEGRADED` |
| Larger Topology | 30s, 3gw | `S13`, r=12, 100%, +120ms | 92.0 | 78.8 | 80 | 12.82 | 2 | 30 | 5 | 2 | `PARTIAL` | `OBSERVING → PARTIAL → PARTIAL → PARTIAL` |

---

## 6. Defects Discovered, Fixes Applied & Retest Results

| # | Defect Observed | Root Cause | Fix Applied | Retest Result |
|---|---|---|---|---|
| 1 | Launching WSN monitoring opened a second standalone Tkinter window (`main.py --sentinel`) and started paused in preview mode | Legacy subprocess coupling to `main.py` GUI | Added headless `WSNBackgroundWorker` ([wsn_worker.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/wsn_worker.py)) reusing `network.py`, `simulation.py`, and `wsn_security.py`; integrated `Start/Stop WSN Monitoring` and `Inject/Clear Jamming` into [sentinel.py](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/sentinel.py) | **PASS** (0 extra windows, live background telemetry, clean shutdown) |
| 2 | Earlier UI iteration had tight vertical height on Windows DPI scaling (`1200×800`) and minor label truncation on KPI 4 & `Unauthorized Write` button | Two vertically stacked right-hand cards + equal `uniform` button weights | Refactored control deck to 3 side-by-side cards, concise KPI labels, proportional button weights `(3, 4, 5)` | **PASS** (0 clipping across `1020×680`, `1200×800`, `1600×900`) |
| 3 | Simultaneous disabled Login form + Logout button when authenticated created minor visual clutter | Static form layout | Collapsed login panel when authenticated and displayed dedicated Active Session panel with permissions summary & Logout | **PASS** (verified in `final_01` & `final_02`) |
| 4 | KPI labeled `OPEN INCIDENTS` while counting `OPEN`, `RESPONDING`, `DEGRADED`, `PARTIAL` | Naming ambiguity | Renamed KPI card to `ACTIVE INCIDENTS` without altering SQL query | **PASS** |

---

## 7. Remaining Limitations & Design Notes

- **Manual human GUI testing (`M-01`)** remains to be performed interactively by the presenter before the live demo (see [SENTINEL_OT_DEMONSTRATION_RUNBOOK.md](file:///D:/UNI/Year%204/Semester%207/Cyber%20Physical%20Systems%20Security/Sentinel-OT/docs/SENTINEL_OT_DEMONSTRATION_RUNBOOK.md)).
- **`Constant` 100% Jamming on `S13` stays `PARTIAL` (expected design behavior, not a bug):** Because `S13` itself is inside the 100% jamming radius, `S13` loses all incident edges (`blocked_no_path = 1`), capping PDR near `93.5%` (~4.9pp below the `98.4%` baseline). At `65%` loss or with multi-gateway failover, `Monitor` reaches `MITIGATED` (`94.9%` / `97.9%`).
- **Sole Gateway Isolation stays `DEGRADED` (`0.0%` PDR):** Physically expected when the single gateway has zero usable links.
- **`main.py` remains untouched** as an optional developer visualization tool and is intentionally never launched by `sentinel.py`.
