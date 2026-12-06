
import tkinter as tk
from tkinter import ttk, messagebox
import hashlib
import secrets
import json
import uuid
import time
import subprocess
import sys

from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

import siem_server as siem


# ========================================
# INITIALIZATION
# ========================================

siem.initialize()

ROOT = Path(__file__).resolve().parent

USERS = {}
session = None
network_process = None

PLC = {
    "temperature": 65.0,
    "pressure": 3.2,
    "threshold": 80.0,
    "temperature_status": "local demo"
}


# ========================================
# AUTHENTICATION
# ========================================

def password_hash(password, salt):

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        200000
    )


for username, password, role in [
    ("operator", "operator-demo", "Operator"),
    ("engineer", "engineer-demo", "Engineer")
]:

    salt = secrets.token_bytes(16)

    USERS[username] = {
        "salt": salt,
        "hash": password_hash(password, salt),
        "role": role
    }


# ========================================
# SIEM EVENT COLLECTION
# ========================================

def event(source, asset, event_type,
          username="", severity="info",
          description="", metadata=None):

    return siem.ingest({
        "event_id": str(uuid.uuid4()),
        "source": source,
        "asset_id": asset,
        "event_type": event_type,
        "username": username,
        "severity": severity,
        "description": description,
        "metadata": metadata or {}
    })


# ========================================
# INDUSTRIAL CORRELATION RULE R3
# ========================================

def correlate_industrial(username, session_id,
                         request_id):

    now = time.time()

    with closing(siem.connect()) as db, db:

        rows = db.execute("""
            SELECT * FROM events
            WHERE username = ?
            AND received_at >= ?
            ORDER BY received_at
        """, (
            username,
            now - 1800
        )).fetchall()

        evidence = {}

        for row in rows:

            metadata = json.loads(
                row["metadata"]
            )

            if metadata.get("session_id") != session_id:
                continue

            kind = row["event_type"]

            if (
                kind == "AUTHENTICATION_SUCCESS"
                and row["source"] == "workstation"
            ):

                evidence["login"] = row

            if (
                metadata.get("request_id") != request_id
                or now - row["received_at"] > 30
            ):
                continue

            if (
                kind == "COMMAND_REQUEST"
                and row["source"] == "workstation"
            ):

                evidence["request"] = row

            if (
                kind == "COMMAND_DENIED"
                and row["source"] == "firewall"
            ):

                evidence["denial"] = row

        if not all(
            k in evidence
            for k in ("login", "request", "denial")
        ):
            return

        if not (
            evidence["login"]["received_at"]
            <= evidence["request"]["received_at"]
            <= evidence["denial"]["received_at"]
        ):
            return

        previous = db.execute("""SELECT incident_id, evidence FROM incidents
            WHERE rule_id='R3' AND asset_id='PLC-01' AND username=? AND status='OPEN'
            ORDER BY created_at DESC LIMIT 1""", (username,)).fetchone()
        new_evidence = [evidence[key]["event_id"] for key in ("login", "request", "denial")]
        if previous:
            combined = list(dict.fromkeys(json.loads(previous["evidence"]) + new_evidence))
            db.execute("UPDATE incidents SET evidence=? WHERE incident_id=?", (json.dumps(combined), previous["incident_id"]))
            return

        incident_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL,
            request_id
        ))

        db.execute("""
            INSERT OR IGNORE INTO incidents
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            incident_id,
            "R3",
            "Unauthorized industrial command blocked",
            "PLC-01",
            username,
            "high",
            "OPEN",
            datetime.now(timezone.utc).isoformat(),
            json.dumps([
                evidence[key]["event_id"]
                for key in ("login", "request", "denial")
            ])
        ))


# ========================================
# WORKSTATION LOGIN
# ========================================

def authenticate(username, password):

    global session

    username = username.strip().lower()

    user = USERS.get(username)

    if user is not None:

        valid = secrets.compare_digest(
            password_hash(password, user["salt"]),
            user["hash"]
        )

    else:
        valid = False

    if not valid:

        event(
            "workstation",
            "ENG-01",
            "AUTHENTICATION_FAILED",
            username or "unknown",
            "warning",
            "Invalid login credentials"
        )

        return False

    # A valid reauthentication of the current session is not a new login.
    if active_session() and session["username"] == username:
        return True

    end_session()

    session = {
        "username": username,
        "role": user["role"],
        "session_id": str(uuid.uuid4()),
        "expires": time.monotonic() + 1800
    }

    event(
        "workstation",
        "ENG-01",
        "AUTHENTICATION_SUCCESS",
        username,
        description="Valid login",
        metadata={
            "session_id": session["session_id"],
            "role": session["role"]
        }
    )

    return True


def active_session():

    return (
        session is not None
        and time.monotonic() < session["expires"]
    )


def end_session():
    global session
    if active_session():
        event(
            "workstation", "ENG-01", "LOGOUT_SUCCESS",
            session["username"], description="Session ended",
            metadata={"session_id": session["session_id"]}
        )
    session = None


# ========================================
# FIREWALL AND VIRTUAL PLC
# ========================================

def industrial_command(action, value=None):

    if not active_session():

        return False, "Login required."

    username = session["username"]

    metadata = {
        "session_id": session["session_id"],
        "request_id": str(uuid.uuid4()),
        "operation": action,
        "target": "PLC-01",
        "role": session["role"]
    }

    event(
        "workstation",
        "ENG-01",
        "COMMAND_REQUEST",
        username,
        description=f"Requested: {action}",
        metadata=metadata
    )

    # Operators can read.
    # Only engineers can change thresholds.

    allowed = (
        action == "READ"
        or (
            action == "WRITE"
            and session["role"] == "Engineer"
        )
    )

    if not allowed:

        event(
            "firewall",
            "FW-01",
            "COMMAND_DENIED",
            username,
            "high",
            "Operation not permitted for this role",
            metadata
        )

        correlate_industrial(
            username,
            metadata["session_id"],
            metadata["request_id"]
        )

        return False, "Firewall blocked the command."

    event(
        "firewall",
        "FW-01",
        "COMMAND_ALLOWED",
        username,
        description="Command permitted",
        metadata=metadata
    )

    if action == "READ":

        event(
            "plc",
            "PLC-01",
            "PLC_READ",
            username,
            description="Industrial readings retrieved",
            metadata=metadata
        )

        return True, (
            f"Temperature: {PLC['temperature']} C | "
            f"Pressure: {PLC['pressure']} bar"
        )

    if not isinstance(value, (int, float)) or not (
        50 <= value <= 120
    ):

        event(
            "plc",
            "PLC-01",
            "INVALID_VALUE",
            username,
            "warning",
            "Threshold outside permitted range",
            metadata
        )

        return False, "PLC rejected the invalid value."

    previous = PLC["threshold"]
    PLC["threshold"] = float(value)

    event(
        "plc",
        "PLC-01",
        "PLC_WRITE",
        username,
        description=(
            f"Threshold changed from "
            f"{previous} to {value}"
        ),
        metadata=metadata
    )

    return True, "PLC threshold updated successfully."


# ========================================
# USER INTERFACE
# ========================================

app = tk.Tk()
app.title("Sentinel OT - Industrial Security")
app.geometry("1200x800")
app.minsize(900, 650)
app.configure(bg="#101827")

style = ttk.Style()
style.theme_use("clam")

style.configure(
    "TButton",
    font=("Segoe UI", 10),
    padding=8
)

style.configure(
    "Treeview",
    font=("Segoe UI", 10),
    rowheight=28
)

style.configure(
    "Treeview.Heading",
    font=("Segoe UI", 10, "bold")
)

header = tk.Frame(app, bg="#101827")
header.pack(fill="x", padx=24, pady=15)

tk.Label(
    header,
    text="SENTINEL OT",
    bg="#101827",
    fg="#38bdf8",
    font=("Segoe UI", 26, "bold")
).pack(anchor="w")

tk.Label(
    header,
    text="Industrial SIEM and Network Resilience",
    bg="#101827",
    fg="#94a3b8",
    font=("Segoe UI", 12)
).pack(anchor="w")

status = tk.StringVar(value="System online")
stats = tk.StringVar()
readings = tk.StringVar()
identity = tk.StringVar(value="Not logged in")
wireless_status = tk.StringVar(value="WSN operational monitoring: waiting for simulator")

tk.Label(
    app,
    textvariable=stats,
    bg="#1e293b",
    fg="white",
    font=("Segoe UI", 15, "bold"),
    pady=12
).pack(fill="x", padx=24)

tk.Label(app, textvariable=wireless_status, bg="#101827", fg="#38bdf8",
         font=("Segoe UI", 11)).pack(fill="x", padx=24, pady=4)

controls = tk.Frame(app, bg="#1e293b")
controls.pack(fill="x", padx=24, pady=10)

tk.Label(
    controls,
    text="Username",
    bg="#1e293b",
    fg="white"
).grid(row=0, column=0, padx=8, pady=8)

username_input = ttk.Combobox(
    controls,
    values=["operator", "engineer"],
    state="readonly",
    width=15
)
username_input.set("operator")
username_input.grid(row=0, column=1, padx=8)

tk.Label(
    controls,
    text="Password",
    bg="#1e293b",
    fg="white"
).grid(row=0, column=2, padx=8)

password_input = ttk.Entry(
    controls,
    show="*",
    width=20
)
password_input.grid(row=0, column=3, padx=8)

tk.Label(
    controls,
    textvariable=identity,
    bg="#1e293b",
    fg="#38bdf8"
).grid(row=0, column=5, padx=10)

tk.Label(
    controls,
    textvariable=readings,
    bg="#1e293b",
    fg="white",
    font=("Segoe UI", 12)
).grid(
    row=1,
    column=0,
    columnspan=6,
    sticky="w",
    padx=12,
    pady=10
)

buttons = tk.Frame(app, bg="#101827")
buttons.pack(fill="x", padx=24, pady=5)

notebook = ttk.Notebook(app)
notebook.pack(
    fill="both",
    expand=True,
    padx=24,
    pady=10
)

events_tab = ttk.Frame(notebook)
incidents_tab = ttk.Frame(notebook)

notebook.add(events_tab, text="Live Events")
notebook.add(incidents_tab, text="Security Incidents")


def make_table(parent, columns):

    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True)

    table = ttk.Treeview(
        frame,
        columns=[c[0] for c in columns],
        show="headings"
    )

    scrollbar = ttk.Scrollbar(
        frame,
        orient="vertical",
        command=table.yview
    )

    table.configure(
        yscrollcommand=scrollbar.set
    )

    for name, width in columns:

        table.heading(name, text=name)
        table.column(name, width=width)

    table.pack(
        side="left",
        fill="both",
        expand=True
    )

    scrollbar.pack(side="right", fill="y")

    table.tag_configure(
        "high", foreground="#dc2626"
    )

    table.tag_configure(
        "warning", foreground="#b45309"
    )

    return table


events_table = make_table(events_tab, [
    ("Time UTC", 90),
    ("Source", 110),
    ("Event", 220),
    ("User", 130),
    ("Severity", 90),
    ("Description", 350)
])

incidents_table = make_table(incidents_tab, [
    ("Rule", 60),
    ("Incident", 390),
    ("Asset", 100),
    ("User", 130),
    ("Severity", 100),
    ("Status", 100)
])


# ========================================
# DASHBOARD REFRESH
# ========================================

def refresh():

    with closing(siem.connect()) as db:

        events = db.execute("""
            SELECT * FROM events
            ORDER BY received_at DESC
            LIMIT 200
        """).fetchall()

        incidents = db.execute("""
            SELECT * FROM incidents
            ORDER BY created_at DESC
            LIMIT 200
        """).fetchall()

        latest_wireless = db.execute("""SELECT metadata, received_at FROM events WHERE source='wsn'
            AND event_type='WSN_TELEMETRY' ORDER BY received_at DESC LIMIT 1""").fetchone()
        event_count = db.execute("""
            SELECT COUNT(*) FROM events
        """).fetchone()[0]

        incident_count = db.execute("""
            SELECT COUNT(*) FROM incidents
            WHERE status IN ('OPEN','RESPONDING','DEGRADED','PARTIAL')
        """).fetchone()[0]

    if latest_wireless:
        w = json.loads(latest_wireless["metadata"])
        live = network_process is not None and network_process.poll() is None
        if w.get("reading_delivered") and w.get("temperature") is not None:
            PLC["temperature"] = w["temperature"]
        # Keep the previous delivered value when S1 packets fail or the stream stops.
        PLC["temperature_status"] = ("S1 live" if live and w.get("reading_delivered")
                                     and time.time() - latest_wireless["received_at"] < 4 else "S1 stale")
        wireless_status.set(f"WSN {'latest' if live else 'last recorded'} | Operational PDR {w['pdr']:.1f}% | "
                            f"Unprotected {w['unprotected_pdr']:.1f}% | {w['state']} | {w['bad_link_count']} abnormal links")

    events_table.delete(
        *events_table.get_children()
    )

    incidents_table.delete(
        *incidents_table.get_children()
    )

    for row in events:

        events_table.insert(
            "",
            "end",
            values=(
                row["timestamp"][11:19],
                row["source"],
                row["event_type"],
                row["username"],
                row["severity"],
                row["description"]
            ),
            tags=(row["severity"],)
        )

    for row in incidents:

        incidents_table.insert(
            "",
            "end",
            values=(
                row["rule_id"],
                row["title"],
                row["asset_id"],
                row["username"],
                row["severity"],
                row["status"]
            ),
            tags=(row["severity"],)
        )

    stats.set(
        f"SIEM: ONLINE     |     "
        f"Events: {event_count}     |     "
        f"Open incidents: {incident_count}"
    )

    readings.set(
        f"PLC Temperature: {PLC['temperature']} C ({PLC['temperature_status']})"
        f"    |    Pressure: {PLC['pressure']} bar"
        f"    |    Threshold: {PLC['threshold']} C"
    )

    if active_session():
        identity.set(f"{session['username']} | {session['role']}")
        if username_input.get() != session["username"]:
            username_input.set(session["username"])
        username_input.configure(state="disabled")
        password_input.configure(state="disabled")
        login_button.configure(state="disabled")
        logout_button.configure(state="normal")
    else:
        identity.set("Not logged in")
        username_input.configure(state="readonly")
        password_input.configure(state="normal")
        login_button.configure(state="normal")
        logout_button.configure(state="disabled")


# ========================================
# GUI ACTIONS
# ========================================

def login_action():

    if active_session():
        status.set("Already logged in. Log out to change accounts.")
        return

    password = password_input.get()
    if not password:
        status.set("Enter a password before logging in.")
        return

    valid = authenticate(username_input.get(), password)

    password_input.delete(0, "end")

    status.set(
        "Login successful"
        if valid else
        "Login rejected"
    )

    refresh()


def logout_action():
    if not active_session():
        return
    end_session()
    status.set("Logged out. Select an account to sign in again.")
    refresh()
    password_input.delete(0, "end")


def read_action():

    success, message = industrial_command("READ")

    status.set(message)
    refresh()


def write_action():

    success, message = industrial_command(
        "WRITE", 95
    )

    status.set(message)
    refresh()


def failed_login_test():

    end_session()
    for _ in range(5):

        authenticate(
            "operator",
            "incorrect-test-password"
        )

    status.set(
        "Five real password checks failed."
        " Review SIEM incidents."
    )

    refresh()


def unauthorized_test():

    authenticate(
        "operator",
        "operator-demo"
    )

    previous = PLC["threshold"]

    success, message = industrial_command(
        "WRITE", 110
    )

    status.set(
        f"{message} Threshold: "
        f"{previous} -> {PLC['threshold']} C"
    )

    refresh()


def normal_test():

    authenticate(
        "engineer",
        "engineer-demo"
    )

    industrial_command("READ")

    success, message = industrial_command(
        "WRITE", 85
    )

    status.set(message)
    refresh()


def open_network():

    global network_process

    if (
        network_process is not None
        and network_process.poll() is None
    ):

        status.set(
            "WSN simulator already running."
        )

        return

    try:

        network_process = subprocess.Popen(
            [sys.executable, str(ROOT / "main.py"), "--sentinel"],
            cwd=str(ROOT)
        )

        status.set(
            "WSN simulator launched with SIEM monitoring."
        )

    except OSError as error:

        messagebox.showerror(
            "Startup error",
            str(error)
        )


login_button = ttk.Button(
    controls, text="Login", command=login_action
)
login_button.grid(row=0, column=4, padx=8)

logout_button = ttk.Button(
    controls, text="Logout", command=logout_action,
    state="disabled"
)
logout_button.grid(row=0, column=6, padx=8)

for label, command in [
    ("Read PLC", read_action),
    ("Write Threshold", write_action),
    ("Normal Test", normal_test),
    ("Failed Login Test", failed_login_test),
    ("Unauthorized Write", unauthorized_test),
    ("Wireless Simulator", open_network),
    ("Refresh", refresh)
]:

    ttk.Button(
        buttons,
        text=label,
        command=command
    ).pack(side="left", padx=3, pady=5)

tk.Label(
    app,
    textvariable=status,
    bg="#1e293b",
    fg="#38bdf8",
    font=("Segoe UI", 11),
    pady=10
).pack(fill="x", padx=24, pady=(0, 10))

def periodic_refresh():
    refresh()
    app.after(1500, periodic_refresh)


def close_app():
    if network_process is not None and network_process.poll() is None:
        messagebox.showinfo("Close Sentinel OT", "Close the wireless simulator window first to finish its monitoring session.")
        return
    app.destroy()

app.protocol("WM_DELETE_WINDOW", close_app)
periodic_refresh()
app.mainloop()
