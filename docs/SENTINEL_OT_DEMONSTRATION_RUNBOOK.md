# Sentinel OT — Live Demonstration Runbook

This runbook guides a presenter through a complete live demonstration of **Sentinel OT — Industrial SIEM and Network Resilience** using **only** the main Sentinel OT desktop dashboard. Do **not** launch `main.py` during the demonstration; all wireless monitoring and interference tests run headlessly inside Sentinel OT.

> **Demonstration Accounts Note:** Two local academic demonstration accounts (`operator` and `engineer`) are pre-initialized in `sentinel.py` for local prototype evaluation. Verify the demonstration passwords in `sentinel.py` (lines 53–56) prior to presenting; never reuse demonstration credentials in real systems.

---

## Step 1 — Launch Sentinel OT
- **Command (PowerShell from project root):**
  ```powershell
  cd "D:\UNI\Year 4\Semester 7\Cyber Physical Systems Security\Sentinel-OT"
  .\.venv\Scripts\python.exe sentinel.py
  ```
- **What should happen:** A single dark-mode desktop window opens titled `Sentinel OT — Industrial SIEM & Network Resilience`. No second window appears.
- **What to say:** *"Sentinel OT launches as a single unified Industrial SOC dashboard connected to our local SQLite SIEM engine."*
- **What could go wrong:** Running global `python` instead of `.\.venv\Scripts\python.exe` may miss `networkx`. Always use the `.venv` interpreter.

---

## Step 2 — Inspect Initial Application State
- **What to observe:**
  - Header pills: `● SIEM ONLINE`, `● WSN STANDBY`, `UNAUTHENTICATED`.
  - KPI cards: `SIEM STATUS: ONLINE`, `SECURITY EVENTS: <actual DB count>`, `ACTIVE INCIDENTS: <actual active count>`, `WIRELESS NETWORK: STANDBY` (no fabricated PDR values).
  - Authentication card: `UNAUTHENTICATED`, login form visible, `Logout` hidden.
  - Virtual PLC card: `PLC-01`, `65.0 °C`, `3.2 bar`, `80.0 °C`, badge `● LOCAL DEMO`.
- **What to say:** *"Notice the dashboard never fabricates metrics—before wireless monitoring starts, WSN shows STANDBY with no fake PDR, and PLC-01 explicitly shows LOCAL DEMO so virtual readings are never confused with physical hardware."*

---

## Step 3 — Log In as Engineer
- **What to click:** Select `engineer` in the `User` dropdown, enter the demonstration Engineer password, and press **Enter** (or click **`Login`**).
- **What should happen:**
  - The login form collapses cleanly and is replaced by the active session view showing `USER: engineer`, `ROLE: Engineer`, live countdown `SESSION: 29m 59s`, `Permitted: Read PLC, Write Threshold (95 °C)`, and **`Logout`**.
  - Status bar displays `SUCCESS | Login successful (engineer · Engineer).`
- **Events created:** `AUTHENTICATION_SUCCESS` (`workstation`, `INFO`).
- **What to say:** *"Authentication uses salted PBKDF2-HMAC-SHA256 with 200,000 iterations and a 30-minute monotonic session timer. Once authenticated, the login form collapses to prevent confusing dual login/logout states."*
- **What could go wrong:** Leaving the password empty displays a warning without creating a failed login event; typing the wrong password logs `AUTHENTICATION_FAILED`.

---

## Step 4 — Normal Operation Demonstration (`Normal Test`)
- **What to click:** Under `SECURITY SCENARIOS`, click **`Normal Test`**.
- **What should happen:** Runs the authorized Engineer sequence (`engineer` session → `READ` → `WRITE 85`), updating Virtual PLC `THRESHOLD` to `85.0 °C` and showing `SUCCESS | PLC threshold updated successfully.`
- **Events created:** `COMMAND_REQUEST`, `COMMAND_ALLOWED`, `PLC_READ`, `COMMAND_REQUEST`, `COMMAND_ALLOWED`, `PLC_WRITE` (`INFO`).
- **Incidents:** None.
- **What to say:** *"Normal Test verifies our baseline legitimate workflow: every industrial action passes through the workstation, application firewall, and virtual PLC, leaving a complete audit trail without false alerts."*

---

## Step 5 — PLC Read Demonstration (`Read PLC`)
- **What to click:** Under `PLC OPERATIONS`, click **`Read PLC`**.
- **What should happen:** Status bar reports `SUCCESS | Temperature: 65.0 C | Pressure: 3.2 bar`.
- **Events created:** `COMMAND_REQUEST` (`workstation`), `COMMAND_ALLOWED` (`firewall`), `PLC_READ` (`plc`).
- **What to say:** *"Both Operators and Engineers are authorized to read virtual PLC telemetry."*

---

## Step 6 — Authorized Write Demonstration (`Write Threshold`)
- **What to click:** While signed in as `engineer`, click **`Write Threshold`** under `PLC OPERATIONS`.
- **What should happen:** Virtual PLC `THRESHOLD` updates from `85.0 °C` to `95.0 °C` (the fixed `95 °C` write action). Status bar shows `SUCCESS | PLC threshold updated successfully.`
- **Events created:** `COMMAND_REQUEST`, `COMMAND_ALLOWED`, `PLC_WRITE` (`Threshold changed from 85.0 to 95`).
- **What to say:** *"Because our active session has the Engineer role and 95 °C is within the valid 50–120 °C safety range, both the firewall and PLC accept the change."*

---

## Step 7 — Failed Login Demonstration (Rule `R1`)
- **What to click:** Under `SECURITY SCENARIOS`, click **`Failed Login Test`**.
- **What should happen:**
  - Ends current session, runs 5 real failing password checks against `operator`, and restores the `UNAUTHENTICATED` login form.
  - `ACTIVE INCIDENTS` KPI increments and turns red (`ACTIVE`).
  - Status bar shows `WARNING | Five real password checks failed. Review SIEM incidents (R1).`
- **Events created:** `LOGOUT_SUCCESS` (if signed in) + 5 × `AUTHENTICATION_FAILED` (`WARNING`, highlighted amber in `Live Events`).
- **Incident created:** Click the **`Security Incidents`** tab to show **`R1`** — `Repeated authentication failures` | Asset: `ENG-01` | User: `operator` | Severity: `HIGH` | Status: `OPEN`.
- **What to say:** *"Five failed logins within 30 seconds for the same user and workstation trigger SIEM correlation rule R1. Additional attempts deduplicate into the same open incident instead of flooding the SOC."*

---

## Step 8 — Unauthorized Write Demonstration (Rule `R3`)
- **What to click:** Switch back to **`Live Events`** (or stay on **`Security Incidents`**) and click **`Unauthorized Write`** under `SECURITY SCENARIOS`.
- **What should happen:**
  - Signs in as `operator` (`Operator` role) and attempts `WRITE 110`.
  - Firewall blocks the command; Virtual PLC `THRESHOLD` stays unchanged at **`95.0 °C`**.
  - Status bar displays `DENIED | Firewall blocked the command. Threshold: 95.0 -> 95.0 C`.
- **Events created:** `AUTHENTICATION_SUCCESS` (`operator`), `COMMAND_REQUEST` (`WRITE`), `COMMAND_DENIED` (`firewall`, `HIGH` — highlighted red).
- **Incident created:** **`R3`** — `Unauthorized industrial command blocked` | Asset: `PLC-01` | User: `operator` | Severity: `HIGH` | Status: `OPEN`.
- **What to say:** *"RBAC is enforced in the backend firewall, not merely by disabling UI buttons. Rule R3 correlates the login, command request, and firewall denial by matching `session_id` and `request_id` in chronological order, while keeping the PLC threshold completely protected."*

---

## Step 9 — Open Network Visualizer & Start Background WSN Monitoring
- **What to click:** Under `NETWORK OPERATIONS`, click **`Open Network Visualizer`** to open the integrated dark-mode WSN Network Visualizer (`tk.Toplevel` window), then click **`Start WSN Monitoring`** on the main Sentinel OT dashboard.
- **What should happen:**
  - The visualizer opens in **`STANDBY`** showing the real 20-sensor / 1-gateway mesh topology with `—` in live KPI cards (no fabricated zero values) and creates zero duplicate SIEM events.
  - Clicking **`Start WSN Monitoring`** transitions both windows through `STARTING` → `CALIBRATING` → `MONITORING` (`LIVE`). No legacy `main.py` window opens.
  - Clicking **`Open Network Visualizer`** again focuses the existing visualizer window rather than opening a duplicate.
- **What to say:** *"The live WSN Visualizer attaches read-only to the single running `WSNBackgroundWorker` via thread-safe snapshots—there is only one Monitor instance, one packet simulation, and zero duplicate SIEM events."*

---

## Step 10 — Observe Baseline Calibration & Normal Monitoring
- **What to observe (within ~1–2 seconds):**
  - `Live Events` displays `WSN_BASELINE` (`Five clean reference batches calibrated`) followed by `WSN_TELEMETRY` (`INFO`, `PDR ~98–99% | 0 abnormal links | NORMAL`).
  - WSN KPI displays `MONITORING · 99.x%` (green) with `0 abnormal links`.
  - Virtual PLC card switches from `● LOCAL DEMO` to **`● S1 LIVE`** (green) and updates Temperature dynamically from simulated `S1` packets.
- **What to say:** *"First, the monitor calibrates on 5 clean reference batches using 40 probes per undirected link. Notice PLC-01 now reflects live simulated S1 telemetry."*

---

## Step 11 — Trigger Simulated Wireless Anomaly (`Inject Jamming`)
- **What to click:** Under `NETWORK OPERATIONS`, click **`Inject Jamming`**.
- **What should happen:**
  - Button changes to **`Clear Jamming`**.
  - Status bar shows `WARNING | Simulated Constant jamming injected (S13, r=12, 100% loss, +120ms delay).`
  - **Batch 1 (within ~1.2s):** WSN KPI turns amber: **`ANOMALY · ~73%`** (`OBSERVING`, `10 abnormal links · Checking persistence`). Virtual PLC shifts to **`● S1 STALE`** because S1's default path is disrupted. No `R5` incident is created yet!
- **What to say:** *"Crucially, the detector is never given the jammer's location. From link probes alone, it detects 10 abnormal links on batch 1 and enters OBSERVING—waiting for a second consecutive abnormal batch before alerting so single-batch noise doesn't cause false alarms."*

---

## Step 12 — Observe Rule `R5` Incident Creation
- **What to observe (~1.2s later, Batch 2):**
  - `Live Events` logs `WSN_ANOMALY` (`HIGH`, `Persistent abnormal link measurements`) followed by `WSN_RESPONSE` (`SIEM enabled measurement-based Dijkstra routing`) and `WSN_RECOVERY_STATUS`.
  - Click **`Security Incidents`** to show **`R5`** — `Suspected wireless communication disruption` | Asset: `WSN-01` | Severity: `HIGH` | Status: `PARTIAL` (or `MITIGATED`).
  - `ACTIVE INCIDENTS` KPI now shows `3` (`R1`, `R3`, `R5`).
- **What to say:** *"Once abnormal measurements persist across 2 consecutive batches, Rule R5 opens a wireless disruption incident and automatically enables measurement-based weighted Dijkstra routing."*

---

## Step 13 — Observe Adaptive Routing & Mitigation
- **What to observe:**
  - On the main dashboard: WSN KPI updates to **`PARTIAL · ~93.5%`** (`Unprot 73.9% · 10 bad · Rerouted 7`) and Virtual PLC switches back from `● S1 STALE` to **`● S1 LIVE`**.
  - In the **WSN Network Visualizer**:
    - On **`Live Topology`**: affected links around `S13` turn dashed red, `S13` turns dark crimson (`NO PATH`), 7 rerouted sensors highlight green, and `S1`'s active path visibly shifts from dashed purple baseline (`S1 → S13 → Gateway`) to solid green defensive (`S1 → S16 → Gateway`) with live packets moving along the new route.
    - Click **`S1`** (or any edge) to inspect live probe measurements, previous vs operational route, and per-sensor delivery (`Operational: 50/50 (100%)` vs `Unprotected: 0/50 (0%)`).
    - Switch to **`Scenario Comparison`** to show Normal Baseline, Unprotected (`73.9%`), and Observation-Driven Defense (`93.5%`) side by side from the exact same worker batch, and check the bottom **PDR History** chart showing the operational and unprotected curves diverging.
- **What to say:** *"Compare operational PDR (~93.5%) against unprotected PDR (~73.9%): weighted Dijkstra (`latency + 200 × loss`, removing dead 100%-loss links) rerouted 7 sensors around the interference and restored live S1 temperature telemetry—while S13 itself remains physically inside the 100% jammer zone, which is why the system honestly reports PARTIAL rather than claiming 100% recovery."*
- *(Optional quick UI highlight)*: Use the **Search** box (e.g., type `WSN`) or **Severity** dropdown (`HIGH`) on `Live Events` and click **`Clear`** to demonstrate client-side SOC filtering without losing row selection during live 1.5s refreshes.

---

## Step 14 — Clear Interference & Observe Verified Recovery
- **What to click:** Click **`Clear Jamming`**.
- **What should happen:**
  - Over the next 2 clean batches (~2.5s), `Monitor` measures actual delivery against baseline (`RECOVERY_BATCHES = 2`), emits `WSN_RECOVERY_STATUS` (`RESOLVED`), transitions `R5` status to **`RESOLVED`**, decrements `ACTIVE INCIDENTS` from `3` to `2`, and returns WSN KPI to **`MONITORING · ~99%`** (`NORMAL`).
- **What to say:** *"Recovery is measured, not assumed: only after two consecutive healthy batches does Sentinel OT transition R5 to RESOLVED and return to normal monitoring."*

---

## Step 15 — Stop WSN Monitoring
- **What to click:** Click **`Stop WSN Monitoring`**.
- **What should happen:**
  - Worker thread exits cleanly (no orphan threads/processes).
  - Button switches back to **`Start WSN Monitoring`**; `Inject Jamming` disables.
  - Header & WSN KPI show `STANDBY` with last recorded PDR; Virtual PLC switches to **`● S1 STALE`**.
- **What to say:** *"Stopping monitoring shuts down the background worker gracefully, preserves historical telemetry, and marks S1 as stale so operators immediately know live streaming has paused."*

---

## Step 16 — Logout & Clean Application Shutdown
- **What to click:** Click **`Logout`** in the Authentication panel (status returns to `UNAUTHENTICATED` and `LOGOUT_SUCCESS` is logged), then close the Sentinel OT window (`X`).
- **What should happen:** Application closes immediately and cleanly, persisting all events and incidents in `sentinel_data/security.db`. Even if closed while WSN monitoring is still running, Sentinel OT automatically stops the background worker cleanly before exiting.
