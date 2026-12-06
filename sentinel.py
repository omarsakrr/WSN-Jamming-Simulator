import ctypes
import hashlib
import json
import secrets
import sys
import time
import tkinter as tk
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tkinter import ttk

import siem_server as siem
from wsn_visualizer import WSNVisualizer
from wsn_worker import WSNBackgroundWorker


# ========================================
# INITIALIZATION & CORE STATE
# ========================================

ROOT = Path(__file__).resolve().parent

USERS = {}
session = None
network_process = None

PLC = {
    "temperature": 65.0,
    "pressure": 3.2,
    "threshold": 80.0,
    "temperature_status": "local demo",
}


# ========================================
# AUTHENTICATION (PRESERVED)
# ========================================

def password_hash(password, salt):

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        200000,
    )


for username, password, role in [
    ("operator", "operator-demo", "Operator"),
    ("engineer", "engineer-demo", "Engineer"),
]:

    salt = secrets.token_bytes(16)

    USERS[username] = {
        "salt": salt,
        "hash": password_hash(password, salt),
        "role": role,
    }


# ========================================
# SIEM EVENT COLLECTION (PRESERVED)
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
        "metadata": metadata or {},
    })


# ========================================
# INDUSTRIAL CORRELATION RULE R3 (PRESERVED)
# ========================================

def correlate_industrial(username, session_id, request_id):

    now = time.time()

    with closing(siem.connect()) as db, db:

        rows = db.execute("""
            SELECT * FROM events
            WHERE username = ?
            AND received_at >= ?
            ORDER BY received_at
        """, (
            username,
            now - 1800,
        )).fetchall()

        evidence = {}

        for row in rows:

            metadata = json.loads(row["metadata"])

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

        if not all(k in evidence for k in ("login", "request", "denial")):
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
            db.execute(
                "UPDATE incidents SET evidence=? WHERE incident_id=?",
                (json.dumps(combined), previous["incident_id"]),
            )
            return

        incident_id = str(uuid.uuid5(uuid.NAMESPACE_URL, request_id))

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
            ]),
        ))


# ========================================
# WORKSTATION LOGIN (PRESERVED)
# ========================================

def authenticate(username, password):

    global session

    username = username.strip().lower()

    user = USERS.get(username)

    if user is not None:

        valid = secrets.compare_digest(
            password_hash(password, user["salt"]),
            user["hash"],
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
            "Invalid login credentials",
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
        "expires": time.monotonic() + 1800,
    }

    event(
        "workstation",
        "ENG-01",
        "AUTHENTICATION_SUCCESS",
        username,
        description="Valid login",
        metadata={
            "session_id": session["session_id"],
            "role": session["role"],
        },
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
            "workstation",
            "ENG-01",
            "LOGOUT_SUCCESS",
            session["username"],
            description="Session ended",
            metadata={"session_id": session["session_id"]},
        )
    session = None


# ========================================
# FIREWALL AND VIRTUAL PLC (PRESERVED)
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
        "role": session["role"],
    }

    event(
        "workstation",
        "ENG-01",
        "COMMAND_REQUEST",
        username,
        description=f"Requested: {action}",
        metadata=metadata,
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
            metadata,
        )

        correlate_industrial(
            username,
            metadata["session_id"],
            metadata["request_id"],
        )

        return False, "Firewall blocked the command."

    event(
        "firewall",
        "FW-01",
        "COMMAND_ALLOWED",
        username,
        description="Command permitted",
        metadata=metadata,
    )

    if action == "READ":

        event(
            "plc",
            "PLC-01",
            "PLC_READ",
            username,
            description="Industrial readings retrieved",
            metadata=metadata,
        )

        return True, (
            f"Temperature: {PLC['temperature']} C | "
            f"Pressure: {PLC['pressure']} bar"
        )

    if not isinstance(value, (int, float)) or not (50 <= value <= 120):

        event(
            "plc",
            "PLC-01",
            "INVALID_VALUE",
            username,
            "warning",
            "Threshold outside permitted range",
            metadata,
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
        metadata=metadata,
    )

    return True, "PLC threshold updated successfully."


# ========================================
# DESIGN SYSTEM & PLATFORM HELPERS
# ========================================

COLORS = {
    "bg": "#0B1220",
    "bg_secondary": "#111C2E",
    "card": "#17263A",
    "elevated": "#1D2E45",
    "border": "#293B52",
    "border_subtle": "#1E3047",
    "accent": "#38BDF8",
    "accent_hover": "#5ACAF9",
    "accent_active": "#1E9FD6",
    "accent_bg": "#112D44",
    "accent_alt": "#818CF8",
    "accent_alt_hover": "#98A1FA",
    "accent_alt_bg": "#1E244A",
    "success": "#22C55E",
    "success_bg": "#123026",
    "warning": "#F59E0B",
    "warning_bg": "#332612",
    "critical": "#EF4444",
    "critical_bg": "#351721",
    "high": "#F87171",
    "text": "#E5EEF8",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
    "text_dark": "#071320",
    "row_even": "#111C2E",
    "row_odd": "#152338",
    "row_warn_even": "#1D1F29",
    "row_warn_odd": "#22232F",
    "row_high_even": "#221826",
    "row_high_odd": "#281B2B",
    "row_crit_even": "#321622",
    "row_crit_odd": "#3B1A28",
    "row_select": "#1E3A5F",
    "btn_disabled_bg": "#132032",
    "btn_disabled_fg": "#4F647E",
}

UI_FONT = "Segoe UI"
MONO_FONT = "Consolas"
REFRESH_INTERVAL_MS = 1500


def enable_windows_dpi_awareness():
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def apply_windows_dark_titlebar(root):
    if sys.platform != "win32":
        return
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
        value = ctypes.c_int(1)
        for attr in (20, 19):
            res = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)
            )
            if res == 0:
                break
    except Exception:
        pass


def configure_styles(root):
    style = ttk.Style(root)
    style.theme_use("clam")

    # Combobox dropdown listbox dark colors
    root.option_add("*TCombobox*Listbox*Background", COLORS["elevated"])
    root.option_add("*TCombobox*Listbox*Foreground", COLORS["text"])
    root.option_add("*TCombobox*Listbox*selectBackground", COLORS["row_select"])
    root.option_add("*TCombobox*Listbox*selectForeground", "#FFFFFF")
    root.option_add("*TCombobox*Listbox*Font", (UI_FONT, 10))

    # Base frames & labels
    style.configure("App.TFrame", background=COLORS["bg"])
    style.configure("Secondary.TFrame", background=COLORS["bg_secondary"])
    style.configure("Card.TFrame", background=COLORS["card"])

    # Inputs
    style.configure(
        "Dark.TEntry",
        fieldbackground=COLORS["elevated"],
        foreground=COLORS["text"],
        insertcolor=COLORS["accent"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["border"],
        darkcolor=COLORS["border"],
        selectbackground=COLORS["row_select"],
        selectforeground="#FFFFFF",
        padding=(8, 5),
        font=(UI_FONT, 10),
    )
    style.map(
        "Dark.TEntry",
        bordercolor=[("focus", COLORS["accent"]), ("disabled", COLORS["border_subtle"])],
        fieldbackground=[("disabled", COLORS["bg_secondary"])],
        foreground=[("disabled", COLORS["text_muted"])],
    )

    style.configure(
        "Dark.TCombobox",
        fieldbackground=COLORS["elevated"],
        background=COLORS["elevated"],
        foreground=COLORS["text"],
        arrowcolor=COLORS["text_secondary"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["border"],
        darkcolor=COLORS["border"],
        selectbackground=COLORS["elevated"],
        selectforeground=COLORS["text"],
        padding=(8, 5),
        font=(UI_FONT, 10),
    )
    style.map(
        "Dark.TCombobox",
        fieldbackground=[
            ("readonly", "disabled", COLORS["bg_secondary"]),
            ("readonly", COLORS["elevated"]),
            ("disabled", COLORS["bg_secondary"]),
        ],
        foreground=[
            ("disabled", COLORS["text_muted"]),
            ("readonly", COLORS["text"]),
        ],
        bordercolor=[("focus", COLORS["accent"]), ("disabled", COLORS["border_subtle"])],
        arrowcolor=[("disabled", COLORS["text_muted"]), ("active", COLORS["accent"])],
    )

    # Button variants
    button_base = {
        "font": (UI_FONT, 8, "bold"),
        "padding": (7, 5),
        "borderwidth": 1,
        "relief": "flat",
        "focuscolor": COLORS["accent"],
        "focusthickness": 1,
    }

    # Primary button (accent cyan)
    style.configure(
        "Primary.TButton",
        background=COLORS["accent"],
        foreground=COLORS["text_dark"],
        bordercolor=COLORS["accent"],
        lightcolor=COLORS["accent"],
        darkcolor=COLORS["accent"],
        **button_base,
    )
    style.map(
        "Primary.TButton",
        background=[
            ("disabled", COLORS["btn_disabled_bg"]),
            ("pressed", COLORS["accent_active"]),
            ("active", COLORS["accent_hover"]),
        ],
        foreground=[("disabled", COLORS["btn_disabled_fg"])],
        bordercolor=[
            ("disabled", COLORS["border_subtle"]),
            ("focus", "#FFFFFF"),
            ("active", COLORS["accent_hover"]),
        ],
    )

    # Secondary button (elevated slate)
    style.configure(
        "Secondary.TButton",
        background=COLORS["elevated"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["elevated"],
        darkcolor=COLORS["elevated"],
        **button_base,
    )
    style.map(
        "Secondary.TButton",
        background=[
            ("disabled", COLORS["btn_disabled_bg"]),
            ("pressed", "#162436"),
            ("active", "#263B57"),
        ],
        foreground=[("disabled", COLORS["btn_disabled_fg"])],
        bordercolor=[
            ("disabled", COLORS["border_subtle"]),
            ("focus", COLORS["accent"]),
            ("active", COLORS["accent"]),
        ],
    )

    # Security scenario: Normal / verification test
    style.configure(
        "TestNormal.TButton",
        background="#162D2A",
        foreground="#86EFAC",
        bordercolor="#225946",
        lightcolor="#162D2A",
        darkcolor="#162D2A",
        **button_base,
    )
    style.map(
        "TestNormal.TButton",
        background=[
            ("disabled", COLORS["btn_disabled_bg"]),
            ("pressed", "#122624"),
            ("active", "#1D3C37"),
        ],
        bordercolor=[("focus", COLORS["success"]), ("active", COLORS["success"])],
    )

    # Security scenario: Warning / failed login test
    style.configure(
        "TestWarn.TButton",
        background=COLORS["warning_bg"],
        foreground="#FCD34D",
        bordercolor="#6B4D18",
        lightcolor=COLORS["warning_bg"],
        darkcolor=COLORS["warning_bg"],
        **button_base,
    )
    style.map(
        "TestWarn.TButton",
        background=[
            ("disabled", COLORS["btn_disabled_bg"]),
            ("pressed", "#291E0E"),
            ("active", "#453318"),
        ],
        bordercolor=[("focus", COLORS["warning"]), ("active", COLORS["warning"])],
    )

    # Security scenario: Unauthorized / critical test
    style.configure(
        "TestDanger.TButton",
        background=COLORS["critical_bg"],
        foreground="#FCA5A5",
        bordercolor="#6E2837",
        lightcolor=COLORS["critical_bg"],
        darkcolor=COLORS["critical_bg"],
        **button_base,
    )
    style.map(
        "TestDanger.TButton",
        background=[
            ("disabled", COLORS["btn_disabled_bg"]),
            ("pressed", "#2B121B"),
            ("active", "#491F2D"),
        ],
        bordercolor=[("focus", COLORS["critical"]), ("active", COLORS["critical"])],
    )

    # Network action button (secondary accent indigo)
    style.configure(
        "Network.TButton",
        background=COLORS["accent_alt_bg"],
        foreground="#C7D2FE",
        bordercolor="#434A8A",
        lightcolor=COLORS["accent_alt_bg"],
        darkcolor=COLORS["accent_alt_bg"],
        **button_base,
    )
    style.map(
        "Network.TButton",
        background=[
            ("disabled", COLORS["btn_disabled_bg"]),
            ("pressed", "#181D3D"),
            ("active", "#2A3263"),
        ],
        bordercolor=[("focus", COLORS["accent_alt"]), ("active", COLORS["accent_alt"])],
    )

    # Compact utility button (filter clear)
    style.configure(
        "Compact.TButton",
        background="#233650",
        foreground=COLORS["text"],
        bordercolor="#3B5373",
        lightcolor="#233650",
        darkcolor="#233650",
        font=(UI_FONT, 8, "bold"),
        padding=(10, 4),
        borderwidth=1,
        relief="flat",
        focuscolor=COLORS["accent"],
    )
    style.map(
        "Compact.TButton",
        background=[("active", "#2D4566")],
        foreground=[("active", "#FFFFFF")],
        bordercolor=[("focus", COLORS["accent"]), ("active", COLORS["accent"])],
    )

    # Notebook
    style.configure(
        "Dark.TNotebook",
        background=COLORS["bg_secondary"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["bg_secondary"],
        darkcolor=COLORS["bg_secondary"],
        borderwidth=0,
        tabmargins=(4, 4, 4, 0),
    )
    style.configure(
        "Dark.TNotebook.Tab",
        background=COLORS["card"],
        foreground=COLORS["text_secondary"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["card"],
        darkcolor=COLORS["card"],
        padding=(14, 6),
        font=(UI_FONT, 9, "bold"),
        borderwidth=0,
        focuscolor=COLORS["accent"],
    )
    style.map(
        "Dark.TNotebook.Tab",
        background=[
            ("selected", COLORS["elevated"]),
            ("active", "#1F324B"),
        ],
        foreground=[
            ("selected", COLORS["accent"]),
            ("active", COLORS["text"]),
        ],
    )

    # Treeview
    style.configure(
        "Dark.Treeview",
        background=COLORS["row_even"],
        fieldbackground=COLORS["row_even"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["row_even"],
        darkcolor=COLORS["row_even"],
        borderwidth=0,
        rowheight=26,
        font=(UI_FONT, 9),
    )
    style.map(
        "Dark.Treeview",
        background=[("selected", COLORS["row_select"])],
        foreground=[("selected", "#FFFFFF")],
    )
    style.configure(
        "Dark.Treeview.Heading",
        background=COLORS["elevated"],
        foreground=COLORS["text_secondary"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["elevated"],
        darkcolor=COLORS["elevated"],
        relief="flat",
        font=(UI_FONT, 8, "bold"),
        padding=(8, 5),
    )
    style.map(
        "Dark.Treeview.Heading",
        background=[("active", "#243854")],
        foreground=[("active", COLORS["text"])],
    )

    # Scrollbars
    for orient in ("Vertical", "Horizontal"):
        style.configure(
            f"Dark.{orient}.TScrollbar",
            background=COLORS["border"],
            troughcolor=COLORS["bg"],
            bordercolor=COLORS["bg_secondary"],
            lightcolor=COLORS["border"],
            darkcolor=COLORS["border"],
            arrowcolor=COLORS["text_secondary"],
            gripcount=0,
            relief="flat",
            arrowsize=12,
        )
        style.map(
            f"Dark.{orient}.TScrollbar",
            background=[("active", "#3A5270"), ("pressed", COLORS["accent"])],
            arrowcolor=[("active", COLORS["text"])],
        )

    return style


# ========================================
# DASHBOARD UI CLASS
# ========================================

class SentinelDashboard:
    """Enterprise dark-mode Industrial SOC dashboard for Sentinel OT."""

    def __init__(self, root, wsn_worker=None):
        self.root = root
        siem.initialize()

        self.root.title("Sentinel OT — Industrial SIEM & Network Resilience")
        self.root.geometry("1280x820")
        self.root.minsize(1020, 680)
        self.root.configure(bg=COLORS["bg"])

        configure_styles(self.root)
        apply_windows_dark_titlebar(self.root)

        self.wsn_worker = wsn_worker if wsn_worker is not None else WSNBackgroundWorker()
        self.visualizer = None
        self._refresh_job = None
        self._wsn_last_phase = "STANDBY"
        self._last_events_rows = []
        self._last_incidents_rows = []
        self._row_cache = {}
        self._auth_ui_mode = None

        # Filter variables
        self.events_search = tk.StringVar()
        self.events_severity = tk.StringVar(value="ALL")
        self.incidents_search = tk.StringVar()
        self.incidents_severity = tk.StringVar(value="ALL")

        self.events_search.trace_add("write", lambda *_: self._render_events_table())
        self.events_severity.trace_add("write", lambda *_: self._render_events_table())
        self.incidents_search.trace_add("write", lambda *_: self._render_incidents_table())
        self.incidents_severity.trace_add("write", lambda *_: self._render_incidents_table())

        self._build_layout()
        self.set_status("System online — monitoring local SIEM database.", "info")

        self.root.protocol("WM_DELETE_WINDOW", self.close_app)
        self.periodic_refresh()

    # ----------------------------------------
    # LAYOUT CONSTRUCTION
    # ----------------------------------------

    def _make_card(self, parent, bg=None, accent_color=None):
        card_bg = bg or COLORS["card"]
        outer = tk.Frame(
            parent,
            bg=card_bg,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            bd=0,
        )
        accent_bar = None
        if accent_color is not None:
            accent_bar = tk.Frame(outer, bg=accent_color, height=3)
            accent_bar.pack(fill="x", side="top")
        body = tk.Frame(outer, bg=card_bg)
        body.pack(fill="both", expand=True)
        return outer, body, accent_bar

    def _make_pill(self, parent, text, fg, bg, padx=9, pady=3):
        return tk.Label(
            parent,
            text=text,
            bg=bg,
            fg=fg,
            font=(UI_FONT, 8, "bold"),
            padx=padx,
            pady=pady,
        )

    def _build_layout(self):
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(3, weight=1)

        self._build_header()
        self._build_kpi_row()
        self._build_control_deck()
        self._build_monitoring_tables()
        self._build_status_bar()

    def _build_header(self):
        bar = tk.Frame(self.root, bg=COLORS["bg_secondary"])
        bar.grid(row=0, column=0, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)

        inner = tk.Frame(bar, bg=COLORS["bg_secondary"])
        inner.grid(row=0, column=0, columnspan=2, sticky="ew", padx=16, pady=(7, 7))
        inner.grid_columnconfigure(1, weight=1)

        # Left branding
        brand = tk.Frame(inner, bg=COLORS["bg_secondary"])
        brand.grid(row=0, column=0, sticky="w")

        tk.Frame(brand, bg=COLORS["accent"], width=4, height=30).pack(
            side="left", fill="y", padx=(0, 10)
        )

        titles = tk.Frame(brand, bg=COLORS["bg_secondary"])
        titles.pack(side="left")

        title_row = tk.Frame(titles, bg=COLORS["bg_secondary"])
        title_row.pack(anchor="w")
        tk.Label(
            title_row,
            text="SENTINEL",
            bg=COLORS["bg_secondary"],
            fg=COLORS["text"],
            font=(UI_FONT, 13, "bold"),
        ).pack(side="left")
        tk.Label(
            title_row,
            text=" OT",
            bg=COLORS["bg_secondary"],
            fg=COLORS["accent"],
            font=(UI_FONT, 13, "bold"),
        ).pack(side="left")
        tk.Label(
            title_row,
            text="   |   Industrial SIEM and Network Resilience",
            bg=COLORS["bg_secondary"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 9),
        ).pack(side="left")

        # Right status badges
        badges = tk.Frame(inner, bg=COLORS["bg_secondary"])
        badges.grid(row=0, column=2, sticky="e")

        self.header_siem_pill = self._make_pill(
            badges, "● SIEM ONLINE", COLORS["success"], COLORS["success_bg"], padx=8, pady=2
        )
        self.header_siem_pill.pack(side="left", padx=(0, 6))

        self.header_wsn_pill = self._make_pill(
            badges, "● WSN STANDBY", COLORS["text_secondary"], COLORS["elevated"], padx=8, pady=2
        )
        self.header_wsn_pill.pack(side="left", padx=(0, 6))

        self.header_session_pill = self._make_pill(
            badges, "UNAUTHENTICATED", COLORS["text_secondary"], COLORS["elevated"], padx=8, pady=2
        )
        self.header_session_pill.pack(side="left")

        # Subtle bottom divider
        tk.Frame(bar, bg=COLORS["border"], height=1).grid(
            row=1, column=0, columnspan=2, sticky="ew"
        )

    def _build_kpi_row(self):
        container = tk.Frame(self.root, bg=COLORS["bg"])
        container.grid(row=1, column=0, sticky="ew", padx=16, pady=(8, 6))

        for col in range(4):
            container.grid_columnconfigure(col, weight=1, uniform="kpi")

        # KPI 1: SIEM Status
        self.kpi_siem = self._create_kpi_card(
            container, 0, "SIEM STATUS", "ONLINE",
            "SQLite engine · Polling 1.5s", COLORS["success"],
        )

        # KPI 2: Total Security Events
        self.kpi_events = self._create_kpi_card(
            container, 1, "SECURITY EVENTS", "0",
            "No events recorded yet", COLORS["accent"],
        )

        # KPI 3: Active Security Incidents (OPEN, RESPONDING, DEGRADED, PARTIAL)
        self.kpi_incidents = self._create_kpi_card(
            container, 2, "ACTIVE INCIDENTS", "0",
            "Active rules · Total: 0", COLORS["success"],
        )

        # KPI 4: Wireless Network Status
        self.kpi_wsn = self._create_kpi_card(
            container, 3, "WIRELESS NETWORK", "STANDBY",
            "Monitoring inactive · Ready", COLORS["accent_alt"],
        )

    def _create_kpi_card(self, parent, col, title, initial_value, initial_sub, accent):
        padx = (0, 5) if col == 0 else (5, 0) if col == 3 else (5, 5)
        outer, body, bar = self._make_card(parent, accent_color=accent)
        outer.grid(row=0, column=col, sticky="nsew", padx=padx)

        top = tk.Frame(body, bg=COLORS["card"])
        top.pack(fill="x", padx=11, pady=(6, 1))

        tk.Label(
            top,
            text=title,
            bg=COLORS["card"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 7, "bold"),
        ).pack(side="left")

        badge = tk.Label(
            top,
            text="",
            bg=COLORS["card"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 7, "bold"),
        )
        badge.pack(side="right")

        value_lbl = tk.Label(
            body,
            text=initial_value,
            bg=COLORS["card"],
            fg=COLORS["text"],
            font=(UI_FONT, 14, "bold"),
            anchor="w",
        )
        value_lbl.pack(fill="x", padx=11, pady=(1, 1))

        sub_lbl = tk.Label(
            body,
            text=initial_sub,
            bg=COLORS["card"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 8),
            anchor="w",
        )
        sub_lbl.pack(fill="x", padx=11, pady=(0, 7))

        return {
            "outer": outer,
            "bar": bar,
            "badge": badge,
            "value": value_lbl,
            "sub": sub_lbl,
        }

    def _build_control_deck(self):
        deck = tk.Frame(self.root, bg=COLORS["bg"])
        deck.grid(row=2, column=0, sticky="ew", padx=16, pady=(2, 8))
        deck.grid_columnconfigure(0, weight=4, uniform="deck")
        deck.grid_columnconfigure(1, weight=4, uniform="deck")
        deck.grid_columnconfigure(2, weight=6, uniform="deck")

        self._build_auth_card(deck)
        self._build_plc_card(deck)
        self._build_operations_card(deck)

    def _build_auth_card(self, parent):
        outer, body, _ = self._make_card(parent)
        outer.grid(row=0, column=0, sticky="nsew", padx=(0, 5))

        # Header
        hdr = tk.Frame(body, bg=COLORS["card"])
        hdr.pack(fill="x", padx=11, pady=(7, 5))

        tk.Label(
            hdr,
            text="AUTHENTICATION & SESSION",
            bg=COLORS["card"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 7, "bold"),
        ).pack(side="left")

        self.auth_state_pill = self._make_pill(
            hdr, "UNAUTHENTICATED", COLORS["warning"], COLORS["warning_bg"], padx=7, pady=1
        )
        self.auth_state_pill.pack(side="right")

        # Current session summary strip
        summary = tk.Frame(
            body,
            bg=COLORS["elevated"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        summary.pack(fill="x", padx=11, pady=(0, 6))
        for col in range(3):
            summary.grid_columnconfigure(col, weight=1, uniform="sess")

        self.session_user_val = self._add_session_cell(summary, 0, "USER", "Not logged in")
        self.session_role_val = self._add_session_cell(summary, 1, "ROLE", "None")
        self.session_ttl_val = self._add_session_cell(summary, 2, "SESSION", "Inactive")

        # Credentials form (visible only when unauthenticated)
        self.auth_login_panel = tk.Frame(body, bg=COLORS["card"])
        self.auth_login_panel.pack(fill="x", padx=11, pady=(0, 8))

        form = tk.Frame(self.auth_login_panel, bg=COLORS["card"])
        form.pack(fill="x", pady=(0, 6))
        form.grid_columnconfigure(1, weight=1)

        tk.Label(
            form,
            text="User",
            bg=COLORS["card"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 8),
        ).grid(row=0, column=0, sticky="w", padx=(0, 8), pady=(0, 4))

        self.username_input = ttk.Combobox(
            form,
            values=["operator", "engineer"],
            state="readonly",
            style="Dark.TCombobox",
            width=14,
        )
        self.username_input.set("operator")
        self.username_input.grid(row=0, column=1, sticky="ew", pady=(0, 4))

        tk.Label(
            form,
            text="Pass",
            bg=COLORS["card"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 8),
        ).grid(row=1, column=0, sticky="w", padx=(0, 8))

        self.password_input = ttk.Entry(
            form,
            show="*",
            style="Dark.TEntry",
        )
        self.password_input.grid(row=1, column=1, sticky="ew")
        self.password_input.bind("<Return>", lambda _e: self.login_action())

        self.login_button = ttk.Button(
            self.auth_login_panel,
            text="Login",
            style="Primary.TButton",
            command=self.login_action,
        )
        self.login_button.pack(fill="x")

        # Authenticated session panel (replaces login form when logged in)
        self.auth_active_panel = tk.Frame(body, bg=COLORS["card"])

        self.session_perm_lbl = tk.Label(
            self.auth_active_panel,
            text="Permitted: Read PLC",
            bg=COLORS["card"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 8),
            anchor="w",
        )
        self.session_perm_lbl.pack(fill="x", pady=(2, 8))

        self.logout_button = ttk.Button(
            self.auth_active_panel,
            text="Logout",
            style="Secondary.TButton",
            command=self.logout_action,
            state="disabled",
        )
        self.logout_button.pack(fill="x")

    def _add_session_cell(self, parent, col, label, initial):
        cell = tk.Frame(parent, bg=COLORS["elevated"])
        cell.grid(row=0, column=col, sticky="nsew", padx=6, pady=4)
        tk.Label(
            cell,
            text=label,
            bg=COLORS["elevated"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 7, "bold"),
        ).pack(anchor="w")
        val = tk.Label(
            cell,
            text=initial,
            bg=COLORS["elevated"],
            fg=COLORS["text"],
            font=(UI_FONT, 8, "bold"),
        )
        val.pack(anchor="w")
        return val

    def _build_plc_card(self, parent):
        outer, body, _ = self._make_card(parent)
        outer.grid(row=0, column=1, sticky="nsew", padx=(5, 5))

        hdr = tk.Frame(body, bg=COLORS["card"])
        hdr.pack(fill="x", padx=11, pady=(7, 5))

        tk.Label(
            hdr,
            text="VIRTUAL PLC (PLC-01)",
            bg=COLORS["card"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 7, "bold"),
        ).pack(side="left")

        self.plc_freshness_pill = self._make_pill(
            hdr, "● LOCAL DEMO", COLORS["accent_alt"], COLORS["accent_alt_bg"], padx=7, pady=1
        )
        self.plc_freshness_pill.pack(side="right")

        # Temperature featured tile (full width)
        temp_tile = tk.Frame(
            body,
            bg=COLORS["elevated"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        temp_tile.pack(fill="x", padx=11, pady=(0, 6))

        t_top = tk.Frame(temp_tile, bg=COLORS["elevated"])
        t_top.pack(fill="x", padx=9, pady=(5, 0))
        tk.Label(
            t_top,
            text="TEMPERATURE (VIRTUAL)",
            bg=COLORS["elevated"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 7, "bold"),
        ).pack(side="left")
        self.plc_temp_sub = tk.Label(
            t_top,
            text="Local demo baseline",
            bg=COLORS["elevated"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 7),
        )
        self.plc_temp_sub.pack(side="right")

        self.plc_temp_val = tk.Label(
            temp_tile,
            text=f"{PLC['temperature']:.1f} °C",
            bg=COLORS["elevated"],
            fg=COLORS["text"],
            font=(MONO_FONT, 14, "bold"),
            anchor="w",
        )
        self.plc_temp_val.pack(fill="x", padx=9, pady=(1, 5))

        # Pressure & Threshold side-by-side tiles
        lower = tk.Frame(body, bg=COLORS["card"])
        lower.pack(fill="both", expand=True, padx=11, pady=(0, 8))
        lower.grid_columnconfigure(0, weight=1, uniform="plclow")
        lower.grid_columnconfigure(1, weight=1, uniform="plclow")

        self.plc_press_val, self.plc_press_sub = self._create_plc_tile(
            lower, 0, "PRESSURE", f"{PLC['pressure']:.1f} bar", "Simulated",
        )
        self.plc_thresh_val, self.plc_thresh_sub = self._create_plc_tile(
            lower, 1, "THRESHOLD", f"{PLC['threshold']:.1f} °C", "Range 50–120 °C",
        )

    def _create_plc_tile(self, parent, col, title, initial_value, subtext):
        padx = (0, 3) if col == 0 else (3, 0)
        tile = tk.Frame(
            parent,
            bg=COLORS["elevated"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        tile.grid(row=0, column=col, sticky="nsew", padx=padx)

        tk.Label(
            tile,
            text=title,
            bg=COLORS["elevated"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 7, "bold"),
        ).pack(anchor="w", padx=9, pady=(5, 0))

        val_lbl = tk.Label(
            tile,
            text=initial_value,
            bg=COLORS["elevated"],
            fg=COLORS["text"],
            font=(MONO_FONT, 12, "bold"),
        )
        val_lbl.pack(anchor="w", padx=9, pady=(1, 0))

        sub_lbl = tk.Label(
            tile,
            text=subtext,
            bg=COLORS["elevated"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 7),
        )
        sub_lbl.pack(anchor="w", padx=9, pady=(0, 5))

        return val_lbl, sub_lbl

    def _build_operations_card(self, parent):
        outer, body, _ = self._make_card(parent)
        outer.grid(row=0, column=2, sticky="nsew", padx=(5, 0))

        tk.Label(
            body,
            text="INDUSTRIAL OPERATIONS",
            bg=COLORS["card"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 7, "bold"),
        ).pack(anchor="w", padx=11, pady=(7, 5))

        groups = tk.Frame(body, bg=COLORS["card"])
        groups.pack(fill="both", expand=True, padx=11, pady=(0, 8))

        # Group 1: PLC Operations
        tk.Label(
            groups,
            text="PLC OPERATIONS",
            bg=COLORS["card"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 7, "bold"),
        ).pack(anchor="w", pady=(0, 2))
        plc_btns = tk.Frame(groups, bg=COLORS["card"])
        plc_btns.pack(fill="x", pady=(0, 6))
        plc_btns.grid_columnconfigure(0, weight=1, uniform="plcops")
        plc_btns.grid_columnconfigure(1, weight=1, uniform="plcops")
        ttk.Button(
            plc_btns, text="Read PLC", style="Primary.TButton", command=self.read_action
        ).grid(row=0, column=0, sticky="ew", padx=(0, 4))
        ttk.Button(
            plc_btns, text="Write Threshold", style="Secondary.TButton", command=self.write_action
        ).grid(row=0, column=1, sticky="ew", padx=(4, 0))

        # Group 2: Security Scenarios
        tk.Label(
            groups,
            text="SECURITY SCENARIOS",
            bg=COLORS["card"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 7, "bold"),
        ).pack(anchor="w", pady=(0, 2))
        sec_btns = tk.Frame(groups, bg=COLORS["card"])
        sec_btns.pack(fill="x", pady=(0, 6))
        sec_btns.grid_columnconfigure(0, weight=3)
        sec_btns.grid_columnconfigure(1, weight=4)
        sec_btns.grid_columnconfigure(2, weight=5)
        ttk.Button(
            sec_btns, text="Normal Test", style="TestNormal.TButton", command=self.normal_test
        ).grid(row=0, column=0, sticky="ew", padx=(0, 3))
        ttk.Button(
            sec_btns, text="Failed Login Test", style="TestWarn.TButton", command=self.failed_login_test
        ).grid(row=0, column=1, sticky="ew", padx=(3, 3))
        ttk.Button(
            sec_btns, text="Unauthorized Write", style="TestDanger.TButton", command=self.unauthorized_test
        ).grid(row=0, column=2, sticky="ew", padx=(3, 0))

        # Group 3: Network Operations (Headless Background WSN Integration)
        tk.Label(
            groups,
            text="NETWORK OPERATIONS",
            bg=COLORS["card"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 7, "bold"),
        ).pack(anchor="w", pady=(0, 2))
        net_btns = tk.Frame(groups, bg=COLORS["card"])
        net_btns.pack(fill="x")
        net_btns.grid_columnconfigure(0, weight=5)
        net_btns.grid_columnconfigure(1, weight=4)

        self.start_wsn_button = ttk.Button(
            net_btns,
            text="Start WSN Monitoring",
            style="Network.TButton",
            command=self.start_wsn_monitoring,
        )
        self.start_wsn_button.grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=(0, 4))

        self.stop_wsn_button = ttk.Button(
            net_btns,
            text="Stop WSN Monitoring",
            style="TestDanger.TButton",
            command=self.stop_wsn_monitoring,
        )

        self.jamming_button = ttk.Button(
            net_btns,
            text="Inject Jamming",
            style="TestWarn.TButton",
            command=self.toggle_wsn_jamming,
            state="disabled",
        )
        self.jamming_button.grid(row=0, column=1, sticky="ew", pady=(0, 4))

        self.visualizer_button = ttk.Button(
            net_btns,
            text="Open Network Visualizer",
            style="Primary.TButton",
            command=self.open_network_visualizer,
        )
        self.visualizer_button.grid(row=1, column=0, sticky="ew", padx=(0, 4))

        ttk.Button(
            net_btns,
            text="Refresh",
            style="Secondary.TButton",
            command=self.manual_refresh,
        ).grid(row=1, column=1, sticky="ew")

    def _build_monitoring_tables(self):
        outer, body, _ = self._make_card(self.root, bg=COLORS["bg_secondary"])
        outer.grid(row=3, column=0, sticky="nsew", padx=16, pady=(0, 8))

        self.notebook = ttk.Notebook(body, style="Dark.TNotebook")
        self.notebook.pack(fill="both", expand=True)

        self.events_tab = tk.Frame(self.notebook, bg=COLORS["bg_secondary"])
        self.incidents_tab = tk.Frame(self.notebook, bg=COLORS["bg_secondary"])

        self.notebook.add(self.events_tab, text="  Live Events (0)  ")
        self.notebook.add(self.incidents_tab, text="  Security Incidents (0)  ")

        # Events tab toolbar + table
        self.events_count_lbl = self._build_filter_toolbar(
            self.events_tab,
            self.events_search,
            self.events_severity,
            "Filter events (source, type, user, description)",
        )
        self.events_table, self.events_empty = self._make_table(
            self.events_tab,
            [
                ("Time UTC", 95, 85, False, "center"),
                ("Source", 115, 95, False, "w"),
                ("Event", 220, 160, False, "w"),
                ("User", 120, 95, False, "w"),
                ("Severity", 100, 85, False, "center"),
                ("Description", 420, 220, True, "w"),
            ],
        )

        # Incidents tab toolbar + table
        self.incidents_count_lbl = self._build_filter_toolbar(
            self.incidents_tab,
            self.incidents_search,
            self.incidents_severity,
            "Filter incidents (rule, title, asset, user, status)",
        )
        self.incidents_table, self.incidents_empty = self._make_table(
            self.incidents_tab,
            [
                ("Rule", 75, 65, False, "center"),
                ("Incident", 420, 220, True, "w"),
                ("Asset", 110, 90, False, "w"),
                ("User", 130, 95, False, "w"),
                ("Severity", 100, 85, False, "center"),
                ("Status", 145, 110, False, "center"),
            ],
        )

    def _build_filter_toolbar(self, parent, search_var, severity_var, label_text):
        bar = tk.Frame(parent, bg=COLORS["elevated"])
        bar.pack(fill="x")

        inner = tk.Frame(bar, bg=COLORS["elevated"])
        inner.pack(fill="x", padx=10, pady=5)

        tk.Label(
            inner,
            text="Search:",
            bg=COLORS["elevated"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 9),
        ).pack(side="left", padx=(0, 6))

        entry = ttk.Entry(
            inner,
            textvariable=search_var,
            style="Dark.TEntry",
            width=30,
        )
        entry.pack(side="left", padx=(0, 12))

        tk.Label(
            inner,
            text="Severity:",
            bg=COLORS["elevated"],
            fg=COLORS["text_secondary"],
            font=(UI_FONT, 9),
        ).pack(side="left", padx=(0, 6))

        sev_box = ttk.Combobox(
            inner,
            textvariable=severity_var,
            values=["ALL", "INFO", "WARNING", "HIGH", "CRITICAL"],
            state="readonly",
            style="Dark.TCombobox",
            width=11,
        )
        sev_box.pack(side="left", padx=(0, 8))

        def clear_filters():
            search_var.set("")
            severity_var.set("ALL")

        ttk.Button(
            inner,
            text="Clear",
            style="Compact.TButton",
            command=clear_filters,
        ).pack(side="left")

        count_lbl = tk.Label(
            inner,
            text=label_text,
            bg=COLORS["elevated"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 8),
        )
        count_lbl.pack(side="right")

        tk.Frame(bar, bg=COLORS["border"], height=1).pack(fill="x")
        return count_lbl

    def _make_table(self, parent, columns):
        wrap = tk.Frame(parent, bg=COLORS["bg_secondary"])
        wrap.pack(fill="both", expand=True)
        wrap.grid_rowconfigure(0, weight=1)
        wrap.grid_columnconfigure(0, weight=1)

        table = ttk.Treeview(
            wrap,
            columns=[c[0] for c in columns],
            show="headings",
            style="Dark.Treeview",
            selectmode="browse",
        )

        y_scroll = ttk.Scrollbar(
            wrap,
            orient="vertical",
            command=table.yview,
            style="Dark.Vertical.TScrollbar",
        )
        x_scroll = ttk.Scrollbar(
            wrap,
            orient="horizontal",
            command=table.xview,
            style="Dark.Horizontal.TScrollbar",
        )
        table.configure(
            yscrollcommand=y_scroll.set,
            xscrollcommand=x_scroll.set,
        )

        for name, width, minwidth, stretch, anchor in columns:
            table.heading(name, text=name.upper(), anchor=anchor)
            table.column(
                name,
                width=width,
                minwidth=minwidth,
                stretch=stretch,
                anchor=anchor,
            )

        table.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")

        corner = tk.Frame(wrap, bg=COLORS["bg"])
        corner.grid(row=1, column=1, sticky="nsew")

        # Configure zebra + semantic severity tags
        table.tag_configure("info_even", background=COLORS["row_even"], foreground=COLORS["text"])
        table.tag_configure("info_odd", background=COLORS["row_odd"], foreground=COLORS["text"])
        table.tag_configure("warning_even", background=COLORS["row_warn_even"], foreground=COLORS["warning"])
        table.tag_configure("warning_odd", background=COLORS["row_warn_odd"], foreground=COLORS["warning"])
        table.tag_configure("high_even", background=COLORS["row_high_even"], foreground=COLORS["high"])
        table.tag_configure("high_odd", background=COLORS["row_high_odd"], foreground=COLORS["high"])
        table.tag_configure(
            "critical_even",
            background=COLORS["row_crit_even"],
            foreground="#FCA5A5",
            font=(UI_FONT, 9, "bold"),
        )
        table.tag_configure(
            "critical_odd",
            background=COLORS["row_crit_odd"],
            foreground="#FCA5A5",
            font=(UI_FONT, 9, "bold"),
        )

        empty_lbl = tk.Label(
            wrap,
            text="No records available.",
            bg=COLORS["row_even"],
            fg=COLORS["text_muted"],
            font=(UI_FONT, 10),
            padx=20,
            pady=12,
        )

        self._row_cache[table] = {}
        return table, empty_lbl

    def _build_status_bar(self):
        bar = tk.Frame(self.root, bg=COLORS["bg_secondary"])
        bar.grid(row=4, column=0, sticky="ew")

        tk.Frame(bar, bg=COLORS["border"], height=1).pack(fill="x")

        inner = tk.Frame(bar, bg=COLORS["bg_secondary"])
        inner.pack(fill="x", padx=16, pady=5)

        self.status_level_pill = self._make_pill(
            inner, "INFO", COLORS["accent"], COLORS["accent_bg"], padx=8, pady=2
        )
        self.status_level_pill.pack(side="left", padx=(0, 10))

        self.status_msg_lbl = tk.Label(
            inner,
            text="System online",
            bg=COLORS["bg_secondary"],
            fg=COLORS["text"],
            font=(UI_FONT, 9),
            anchor="w",
        )
        self.status_msg_lbl.pack(side="left", fill="x", expand=True)

        self.status_meta_lbl = tk.Label(
            inner,
            text="Auto-refresh: 1.5s",
            bg=COLORS["bg_secondary"],
            fg=COLORS["text_muted"],
            font=(MONO_FONT, 8),
        )
        self.status_meta_lbl.pack(side="right")

    # ----------------------------------------
    # STATUS & NOTIFICATION HANDLING
    # ----------------------------------------

    def set_status(self, message, level="info"):
        styles = {
            "info": ("INFO", COLORS["accent"], COLORS["accent_bg"]),
            "success": ("SUCCESS", COLORS["success"], COLORS["success_bg"]),
            "warning": ("WARNING", COLORS["warning"], COLORS["warning_bg"]),
            "denied": ("DENIED", COLORS["critical"], COLORS["critical_bg"]),
            "error": ("ERROR", COLORS["critical"], COLORS["critical_bg"]),
        }
        badge_text, fg, bg = styles.get(level, styles["info"])
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")

        self.status_level_pill.configure(text=badge_text, fg=fg, bg=bg)
        self.status_msg_lbl.configure(text=message)
        self.status_meta_lbl.configure(text=f"Updated {stamp}  ·  Auto-refresh: 1.5s")

    # ----------------------------------------
    # INCREMENTAL TREEVIEW SYNCHRONIZATION
    # ----------------------------------------

    def _row_tag(self, severity, index):
        sev = (severity or "info").lower()
        if sev not in ("info", "warning", "high", "critical"):
            sev = "info"
        parity = "even" if index % 2 == 0 else "odd"
        return f"{sev}_{parity}"

    def _sync_table(self, table, empty_lbl, desired_rows, empty_message):
        """Synchronize Treeview incrementally by stable DB IDs without full clear."""
        prev_selection = table.selection()
        prev_children = list(table.get_children())
        prev_set = set(prev_children)

        top_frac, bottom_frac = table.yview()
        was_at_bottom = bool(prev_children) and bottom_frac >= 0.999 and top_frac > 0.0

        desired_ids = [row_id for row_id, _, _ in desired_rows]
        desired_set = set(desired_ids)
        has_new_items = any(row_id not in prev_set for row_id in desired_ids)

        cache = self._row_cache[table]

        # 1. Remove rows no longer present in the current view
        removed = [row_id for row_id in prev_children if row_id not in desired_set]
        if removed:
            table.delete(*removed)
            for row_id in removed:
                cache.pop(row_id, None)

        # 2. Insert new rows and update/reposition existing rows in place
        for idx, (row_id, values, tag) in enumerate(desired_rows):
            tags = (tag,)
            state = (values, tags)
            if row_id not in prev_set:
                table.insert("", idx, iid=row_id, values=values, tags=tags)
                cache[row_id] = state
            else:
                if cache.get(row_id) != state:
                    table.item(row_id, values=values, tags=tags)
                    cache[row_id] = state
                if table.index(row_id) != idx:
                    table.move(row_id, "", idx)

        # 3. Restore selection for rows that remain visible
        if prev_selection:
            keep = [row_id for row_id in prev_selection if row_id in desired_set]
            if keep:
                table.selection_set(keep)

        # 4. Preserve scroll position; auto-scroll only if already at bottom and new items arrived
        if desired_rows:
            empty_lbl.place_forget()
            if was_at_bottom and has_new_items:
                table.yview_moveto(1.0)
            elif prev_children:
                table.yview_moveto(top_frac)
        else:
            empty_lbl.configure(text=empty_message)
            empty_lbl.place(relx=0.5, rely=0.52, anchor="center")

    def _render_events_table(self):
        query = self.events_search.get().strip().lower()
        sev_filter = self.events_severity.get().upper()

        filtered = []
        for row in self._last_events_rows:
            sev = (row["severity"] or "info").upper()
            if sev_filter != "ALL" and sev != sev_filter:
                continue
            values = (
                row["timestamp"][11:19],
                row["source"],
                row["event_type"],
                row["username"],
                sev,
                row["description"],
            )
            if query and not any(query in str(v).lower() for v in values):
                continue
            filtered.append((row["event_id"], values, row["severity"]))

        desired = [
            (row_id, values, self._row_tag(sev, idx))
            for idx, (row_id, values, sev) in enumerate(filtered)
        ]

        empty_msg = (
            "No security events match the current filter."
            if (query or sev_filter != "ALL") and self._last_events_rows
            else "No security events recorded in the SIEM database."
        )
        self._sync_table(self.events_table, self.events_empty, desired, empty_msg)
        self.events_count_lbl.configure(
            text=f"Showing {len(desired)} of {len(self._last_events_rows)} recent events"
        )

    def _render_incidents_table(self):
        query = self.incidents_search.get().strip().lower()
        sev_filter = self.incidents_severity.get().upper()

        filtered = []
        for row in self._last_incidents_rows:
            sev = (row["severity"] or "info").upper()
            if sev_filter != "ALL" and sev != sev_filter:
                continue
            values = (
                row["rule_id"],
                row["title"],
                row["asset_id"],
                row["username"],
                sev,
                row["status"],
            )
            if query and not any(query in str(v).lower() for v in values):
                continue
            filtered.append((row["incident_id"], values, row["severity"]))

        desired = [
            (row_id, values, self._row_tag(sev, idx))
            for idx, (row_id, values, sev) in enumerate(filtered)
        ]

        empty_msg = (
            "No security incidents match the current filter."
            if (query or sev_filter != "ALL") and self._last_incidents_rows
            else "No security incidents detected."
        )
        self._sync_table(self.incidents_table, self.incidents_empty, desired, empty_msg)
        self.incidents_count_lbl.configure(
            text=f"Showing {len(desired)} of {len(self._last_incidents_rows)} recorded incidents"
        )

    # ----------------------------------------
    # DASHBOARD REFRESH (REAL DATA ONLY)
    # ----------------------------------------

    def refresh(self):
        try:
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

                latest_wireless = db.execute("""
                    SELECT metadata, received_at FROM events
                    WHERE source='wsn' AND event_type='WSN_TELEMETRY'
                    ORDER BY received_at DESC LIMIT 1
                """).fetchone()

                event_count = db.execute(
                    "SELECT COUNT(*) FROM events"
                ).fetchone()[0]

                incident_count = db.execute("""
                    SELECT COUNT(*) FROM incidents
                    WHERE status IN ('OPEN','RESPONDING','DEGRADED','PARTIAL')
                """).fetchone()[0]

                total_incidents = db.execute(
                    "SELECT COUNT(*) FROM incidents"
                ).fetchone()[0]
        except Exception as exc:
            self._update_siem_error(exc)
            return

        # Update SIEM Online status
        self.header_siem_pill.configure(
            text="● SIEM ONLINE", fg=COLORS["success"], bg=COLORS["success_bg"]
        )
        self.kpi_siem["bar"].configure(bg=COLORS["success"])
        self.kpi_siem["value"].configure(text="ONLINE", fg=COLORS["success"])
        self.kpi_siem["sub"].configure(text="Local SQLite engine · Connected")

        # Update Events KPI
        self.kpi_events["value"].configure(text=f"{event_count:,}", fg=COLORS["text"])
        if events:
            last_utc = events[0]["timestamp"][11:19]
            self.kpi_events["sub"].configure(
                text=f"Last {last_utc} UTC · View cap 200"
            )
        else:
            self.kpi_events["sub"].configure(text="No security events recorded")

        # Update Incidents KPI (exact existing active statuses)
        inc_color = COLORS["critical"] if incident_count > 0 else COLORS["success"]
        self.kpi_incidents["bar"].configure(bg=inc_color)
        self.kpi_incidents["value"].configure(text=f"{incident_count:,}", fg=inc_color)
        self.kpi_incidents["badge"].configure(
            text="ACTIVE" if incident_count > 0 else "CLEAR",
            fg=inc_color,
        )
        self.kpi_incidents["sub"].configure(
            text=f"Active rules · Total recorded: {total_incidents}"
        )

        # Update Wireless & Virtual PLC state using headless worker + real DB telemetry
        wsn_snap = self.wsn_worker.status_snapshot()
        phase = wsn_snap["phase"]
        if phase == "ERROR" and self._wsn_last_phase != "ERROR":
            self.set_status(
                f"WSN background monitor stopped with error: {wsn_snap['error']}",
                "error",
            )
        elif (
            self._wsn_last_phase in ("STARTING", "CALIBRATING", "MONITORING")
            and phase == "STANDBY"
        ):
            self.set_status("WSN background monitoring stopped.", "info")
        self._wsn_last_phase = phase

        self._update_wireless_and_plc(wsn_snap, latest_wireless)

        # Update tables incrementally
        self._last_events_rows = events
        self._last_incidents_rows = incidents
        self.notebook.tab(0, text=f"  Live Events ({len(events)})  ")
        self.notebook.tab(1, text=f"  Security Incidents ({len(incidents)})  ")
        self._render_events_table()
        self._render_incidents_table()

        # Update session panel
        self._update_session_ui()

    def _update_siem_error(self, exc):
        self.header_siem_pill.configure(
            text="● SIEM ERROR", fg=COLORS["critical"], bg=COLORS["critical_bg"]
        )
        self.kpi_siem["bar"].configure(bg=COLORS["critical"])
        self.kpi_siem["value"].configure(text="ERROR", fg=COLORS["critical"])
        self.kpi_siem["sub"].configure(text=f"Database error: {exc}")
        self.set_status(f"SIEM database refresh failed: {exc}", "error")

    def _update_wireless_and_plc(self, wsn_snap, latest_wireless):
        live = wsn_snap["running"]
        phase = wsn_snap["phase"]

        # Update Start / Stop and Jamming controls to reflect actual worker state
        if live:
            if self.start_wsn_button.winfo_manager():
                self.start_wsn_button.grid_remove()
            if not self.stop_wsn_button.winfo_manager():
                self.stop_wsn_button.grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=(0, 4))
            if phase == "MONITORING":
                self.jamming_button.configure(state="normal")
                if wsn_snap["jamming_active"]:
                    self.jamming_button.configure(
                        text="Clear Jamming", style="TestNormal.TButton"
                    )
                else:
                    self.jamming_button.configure(
                        text="Inject Jamming", style="TestWarn.TButton"
                    )
            else:
                self.jamming_button.configure(
                    text="Inject Jamming", style="TestWarn.TButton", state="disabled"
                )
        else:
            if self.stop_wsn_button.winfo_manager():
                self.stop_wsn_button.grid_remove()
            if not self.start_wsn_button.winfo_manager():
                self.start_wsn_button.grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=(0, 4))
            self.jamming_button.configure(
                text="Inject Jamming", style="TestWarn.TButton", state="disabled"
            )

        # Update PLC virtual temperature & freshness using exact existing logic
        if latest_wireless:
            w = json.loads(latest_wireless["metadata"])
            if w.get("reading_delivered") and w.get("temperature") is not None:
                PLC["temperature"] = w["temperature"]
            is_fresh = (
                live
                and phase == "MONITORING"
                and bool(w.get("reading_delivered"))
                and (time.time() - latest_wireless["received_at"] < 4)
            )
            PLC["temperature_status"] = "S1 live" if is_fresh else "S1 stale"
        else:
            w = None

        # Update WSN KPI & Header pill strictly from real worker lifecycle + DB telemetry
        if phase == "ERROR":
            err = wsn_snap.get("error") or "Worker terminated unexpectedly"
            self.header_wsn_pill.configure(
                text="● WSN ERROR", fg=COLORS["critical"], bg=COLORS["critical_bg"]
            )
            self.kpi_wsn["bar"].configure(bg=COLORS["critical"])
            self.kpi_wsn["badge"].configure(text="ERROR", fg=COLORS["critical"])
            self.kpi_wsn["value"].configure(
                text="ERROR", fg=COLORS["critical"], font=(UI_FONT, 14, "bold")
            )
            self.kpi_wsn["sub"].configure(text=err[:42])
        elif phase == "STARTING":
            self.header_wsn_pill.configure(
                text="● WSN STARTING", fg=COLORS["accent"], bg=COLORS["accent_bg"]
            )
            self.kpi_wsn["bar"].configure(bg=COLORS["accent"])
            self.kpi_wsn["badge"].configure(text="STARTING", fg=COLORS["accent"])
            self.kpi_wsn["value"].configure(
                text="STARTING", fg=COLORS["accent"], font=(UI_FONT, 14, "bold")
            )
            self.kpi_wsn["sub"].configure(text="Building 20-sensor mesh topology")
        elif phase == "CALIBRATING":
            self.header_wsn_pill.configure(
                text="● WSN CALIBRATING", fg=COLORS["accent"], bg=COLORS["accent_bg"]
            )
            self.kpi_wsn["bar"].configure(bg=COLORS["accent"])
            self.kpi_wsn["badge"].configure(text="CALIBRATING", fg=COLORS["accent"])
            self.kpi_wsn["value"].configure(
                text="CALIBRATING", fg=COLORS["accent"], font=(UI_FONT, 14, "bold")
            )
            self.kpi_wsn["sub"].configure(text="Running 5 clean baseline batches")
        elif live and w is not None and (time.time() - latest_wireless["received_at"] < 6):
            state = w.get("state", "NORMAL")
            pdr = w.get("pdr")
            unprot = w.get("unprotected_pdr")
            bad_links = w.get("bad_link_count", 0)
            rerouted = w.get("rerouted", 0)
            no_path = w.get("no_path", 0)

            if state == "NORMAL":
                color, pill, badge = COLORS["success"], "● WSN MONITORING", "NORMAL"
                val_txt = f"MONITORING · {pdr:.1f}%"
                sub_txt = f"Op PDR {pdr:.1f}% · 0 abnormal links"
            elif state == "OBSERVING":
                color, pill, badge = COLORS["warning"], "● WSN ANOMALY", "OBSERVING"
                val_txt = f"ANOMALY · {pdr:.1f}%"
                sub_txt = f"{bad_links} abnormal links · Checking persistence"
            elif state == "PARTIAL":
                color, pill, badge = COLORS["warning"], "● WSN RESPONDING", "PARTIAL"
                val_txt = f"PARTIAL · {pdr:.1f}%"
                sub_txt = f"Unprot {unprot:.1f}% · {bad_links} bad · Rerouted {rerouted}"
            elif state == "MITIGATED":
                color, pill, badge = COLORS["accent"], "● WSN MITIGATED", "MITIGATED"
                val_txt = f"MITIGATED · {pdr:.1f}%"
                sub_txt = f"Unprot {unprot:.1f}% · {bad_links} bad · Rerouted {rerouted}"
            elif state == "DEGRADED":
                color, pill, badge = COLORS["critical"], "● WSN DEGRADED", "RESPONDING"
                val_txt = f"DEGRADED · {pdr:.1f}%"
                sub_txt = f"Unprot {unprot:.1f}% · {no_path} isolated · {bad_links} bad"
            elif state == "RESOLVED":
                color, pill, badge = COLORS["success"], "● WSN RESOLVED", "RESOLVED"
                val_txt = f"RESOLVED · {pdr:.1f}%"
                sub_txt = f"Recovery verified · Op PDR {pdr:.1f}%"
            else:
                color, pill, badge = COLORS["accent_alt"], f"● WSN {state}", state
                val_txt = f"{state} · {pdr:.1f}%"
                sub_txt = f"Unprot {unprot:.1f}% · {bad_links} abnormal links"

            self.header_wsn_pill.configure(text=pill, fg=color, bg=COLORS["elevated"])
            self.kpi_wsn["bar"].configure(bg=color)
            self.kpi_wsn["badge"].configure(text=badge, fg=color)
            self.kpi_wsn["value"].configure(
                text=val_txt, fg=color, font=(UI_FONT, 13, "bold")
            )
            self.kpi_wsn["sub"].configure(text=sub_txt)
        elif live:
            self.header_wsn_pill.configure(
                text="● WSN MONITORING", fg=COLORS["accent"], bg=COLORS["accent_bg"]
            )
            self.kpi_wsn["bar"].configure(bg=COLORS["accent"])
            self.kpi_wsn["badge"].configure(text="ACTIVE", fg=COLORS["accent"])
            self.kpi_wsn["value"].configure(
                text="MONITORING", fg=COLORS["accent"], font=(UI_FONT, 14, "bold")
            )
            self.kpi_wsn["sub"].configure(text="Awaiting next WSN telemetry batch")
        elif w is not None:
            state = w.get("state", "UNKNOWN")
            pdr = w.get("pdr")
            unprot = w.get("unprotected_pdr")
            bad_links = w.get("bad_link_count", 0)
            self.header_wsn_pill.configure(
                text="● WSN STANDBY", fg=COLORS["text_secondary"], bg=COLORS["elevated"]
            )
            self.kpi_wsn["bar"].configure(bg=COLORS["border"])
            self.kpi_wsn["badge"].configure(text="STANDBY", fg=COLORS["text_secondary"])
            self.kpi_wsn["value"].configure(
                text=f"STANDBY · {pdr:.1f}%",
                fg=COLORS["text_secondary"],
                font=(UI_FONT, 14, "bold"),
            )
            self.kpi_wsn["sub"].configure(
                text=f"Last: {state} · Unprot {unprot:.1f}% · {bad_links} bad"
            )
        else:
            self.header_wsn_pill.configure(
                text="● WSN STANDBY", fg=COLORS["text_secondary"], bg=COLORS["elevated"]
            )
            self.kpi_wsn["bar"].configure(bg=COLORS["accent_alt"])
            self.kpi_wsn["badge"].configure(text="STANDBY", fg=COLORS["text_secondary"])
            self.kpi_wsn["value"].configure(
                text="STANDBY", fg=COLORS["text_secondary"], font=(UI_FONT, 14, "bold")
            )
            self.kpi_wsn["sub"].configure(text="Monitoring inactive · No telemetry yet")

        # Update Virtual PLC panel
        self.plc_temp_val.configure(text=f"{PLC['temperature']:.1f} °C")
        self.plc_press_val.configure(text=f"{PLC['pressure']:.1f} bar")
        self.plc_thresh_val.configure(text=f"{PLC['threshold']:.1f} °C")

        t_status = PLC["temperature_status"]
        if t_status == "S1 live":
            self.plc_freshness_pill.configure(
                text="● S1 LIVE", fg=COLORS["success"], bg=COLORS["success_bg"]
            )
            self.plc_temp_val.configure(fg=COLORS["success"])
            self.plc_temp_sub.configure(text="Live simulated S1 stream")
        elif t_status == "S1 stale":
            self.plc_freshness_pill.configure(
                text="● S1 STALE", fg=COLORS["warning"], bg=COLORS["warning_bg"]
            )
            self.plc_temp_val.configure(fg=COLORS["warning"])
            self.plc_temp_sub.configure(text="Last delivered S1 (stale)")
        else:
            self.plc_freshness_pill.configure(
                text="● LOCAL DEMO", fg=COLORS["accent_alt"], bg=COLORS["accent_alt_bg"]
            )
            self.plc_temp_val.configure(fg=COLORS["text"])
            self.plc_temp_sub.configure(text="Local demo baseline")

    def _update_session_ui(self):
        if active_session():
            remaining = max(0, int(session["expires"] - time.monotonic()))
            mins, secs = divmod(remaining, 60)

            self.auth_state_pill.configure(
                text="AUTHENTICATED", fg=COLORS["success"], bg=COLORS["success_bg"]
            )
            self.header_session_pill.configure(
                text=f"● {session['username']} · {session['role']}",
                fg=COLORS["accent"],
                bg=COLORS["accent_bg"],
            )
            self.session_user_val.configure(text=session["username"], fg=COLORS["accent"])
            self.session_role_val.configure(text=session["role"], fg=COLORS["text"])
            self.session_ttl_val.configure(
                text=f"{mins:02d}m {secs:02d}s", fg=COLORS["success"]
            )

            perms = (
                "Permitted: Read PLC, Write Threshold (95 °C)"
                if session["role"] == "Engineer"
                else "Permitted: Read PLC only (Write blocked)"
            )
            self.session_perm_lbl.configure(text=perms)

            if self.username_input.get() != session["username"]:
                self.username_input.set(session["username"])
            self.username_input.configure(state="disabled")
            self.password_input.configure(state="disabled")
            self.login_button.configure(state="disabled")
            self.logout_button.configure(state="normal")

            if self._auth_ui_mode != "authenticated":
                self.auth_login_panel.pack_forget()
                self.auth_active_panel.pack(fill="x", padx=11, pady=(4, 8))
                self._auth_ui_mode = "authenticated"
        else:
            self.auth_state_pill.configure(
                text="UNAUTHENTICATED", fg=COLORS["warning"], bg=COLORS["warning_bg"]
            )
            self.header_session_pill.configure(
                text="UNAUTHENTICATED",
                fg=COLORS["text_secondary"],
                bg=COLORS["elevated"],
            )
            self.session_user_val.configure(text="Not logged in", fg=COLORS["text_muted"])
            self.session_role_val.configure(text="None", fg=COLORS["text_muted"])
            self.session_ttl_val.configure(text="Inactive", fg=COLORS["text_muted"])

            self.username_input.configure(state="readonly")
            self.password_input.configure(state="normal")
            self.login_button.configure(state="normal")
            self.logout_button.configure(state="disabled")

            if self._auth_ui_mode != "unauthenticated":
                self.auth_active_panel.pack_forget()
                self.auth_login_panel.pack(fill="x", padx=11, pady=(0, 8))
                self._auth_ui_mode = "unauthenticated"

    # ----------------------------------------
    # GUI ACTIONS (PRESERVED BEHAVIOR)
    # ----------------------------------------

    def login_action(self):
        if active_session():
            self.set_status("Already logged in. Log out to change accounts.", "warning")
            return

        password = self.password_input.get()
        if not password:
            self.set_status("Enter a password before logging in.", "warning")
            return

        valid = authenticate(self.username_input.get(), password)
        self.password_input.delete(0, "end")

        if valid:
            self.set_status(
                f"Login successful ({session['username']} · {session['role']}).",
                "success",
            )
        else:
            self.set_status("Login rejected — invalid credentials.", "denied")

        self.refresh()

    def logout_action(self):
        if not active_session():
            return
        end_session()
        self.set_status("Logged out. Select an account to sign in again.", "info")
        self.refresh()
        self.password_input.delete(0, "end")

    def read_action(self):
        success, message = industrial_command("READ")
        self.set_status(message, "success" if success else "warning")
        self.refresh()

    def write_action(self):
        # Fixed 95 C write behavior preserved identically
        success, message = industrial_command("WRITE", 95)
        if success:
            level = "success"
        elif "blocked" in message.lower():
            level = "denied"
        else:
            level = "warning"
        self.set_status(message, level)
        self.refresh()

    def failed_login_test(self):
        end_session()
        for _ in range(5):
            authenticate("operator", "incorrect-test-password")

        self.set_status(
            "Five real password checks failed. Review SIEM incidents (R1).",
            "warning",
        )
        self.refresh()

    def unauthorized_test(self):
        authenticate("operator", "operator-demo")
        previous = PLC["threshold"]
        _success, message = industrial_command("WRITE", 110)

        self.set_status(
            f"{message} Threshold: {previous} -> {PLC['threshold']} C",
            "denied",
        )
        self.refresh()

    def normal_test(self):
        authenticate("engineer", "engineer-demo")
        industrial_command("READ")
        success, message = industrial_command("WRITE", 85)

        self.set_status(message, "success" if success else "warning")
        self.refresh()

    def start_wsn_monitoring(self):
        started, message = self.wsn_worker.start()
        self.set_status(message, "success" if started else "info")
        self.refresh()

    def stop_wsn_monitoring(self):
        stopped, message = self.wsn_worker.stop(timeout=5.0)
        self.set_status(message, "info" if stopped else "warning")
        self.refresh()

    def toggle_wsn_jamming(self):
        if not self.wsn_worker.is_running():
            self.set_status("Start WSN monitoring before simulating interference.", "warning")
            return
        if self.wsn_worker.is_jamming():
            self.wsn_worker.set_jamming(False)
            self.set_status(
                "Simulated WSN jamming cleared — verifying recovery across 2 clean batches.",
                "info",
            )
        else:
            self.wsn_worker.set_jamming(True)
            self.set_status(
                "Simulated Constant jamming injected (S13, r=12, 100% loss, +120ms delay).",
                "warning",
            )
        self.refresh()

    def open_network_visualizer(self):
        if self.visualizer is not None and self.visualizer.is_open():
            self.visualizer.focus()
            self.set_status("WSN Network Visualizer is already open — focused window.", "info")
            return
        self.visualizer = WSNVisualizer(
            self.root,
            self.wsn_worker,
            on_close=self._on_visualizer_closed,
        )
        self.set_status("Opened WSN Network Visualizer attached to active worker.", "info")

    def _on_visualizer_closed(self):
        self.visualizer = None

    def manual_refresh(self):
        self.refresh()
        self.set_status("Dashboard refreshed from SIEM database.", "info")

    def periodic_refresh(self):
        self.refresh()
        self._refresh_job = self.root.after(REFRESH_INTERVAL_MS, self.periodic_refresh)

    def close_app(self):
        if self._refresh_job is not None:
            try:
                self.root.after_cancel(self._refresh_job)
            except Exception:
                pass
            self._refresh_job = None
        if self.visualizer is not None and self.visualizer.is_open():
            self.visualizer.close()
        if self.wsn_worker.is_running():
            self.wsn_worker.stop(timeout=4.0)
        self.root.destroy()


def main():
    enable_windows_dpi_awareness()
    root = tk.Tk()
    SentinelDashboard(root)
    root.mainloop()


if __name__ == "__main__":
    main()
