"""Live WSN Network Visualizer for Sentinel OT.

Hosted in a Tkinter Toplevel window within the Sentinel OT process and attached
strictly as a read-only observer to the single running WSNBackgroundWorker.
Never creates a second Tk root, second mainloop, second Monitor instance, or
duplicate SIEM events.
"""

import ctypes
import math
import random
import sys
import tkinter as tk
from datetime import datetime, timezone
from tkinter import ttk


COLORS = {
    "bg": "#0B1220",
    "bg_secondary": "#111C2E",
    "card": "#17263A",
    "elevated": "#1D2E45",
    "border": "#293B52",
    "accent": "#38BDF8",
    "accent_bg": "#112D44",
    "accent_alt": "#818CF8",
    "accent_alt_bg": "#1E244A",
    "gateway": "#2563EB",
    "gateway_ring": "#93C5FD",
    "success": "#22C55E",
    "success_bg": "#123026",
    "warning": "#F59E0B",
    "warning_bg": "#332612",
    "critical": "#EF4444",
    "critical_bg": "#351721",
    "text": "#E5EEF8",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
    "link_normal": "#324A66",
    "row_even": "#111C2E",
    "row_odd": "#152338",
}

UI_FONT = "Segoe UI"
MONO_FONT = "Consolas"
POLL_INTERVAL_MS = 500
ANIM_INTERVAL_MS = 65


def _apply_windows_dark_titlebar(win):
    if sys.platform != "win32":
        return
    try:
        win.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(win.winfo_id()) or win.winfo_id()
        value = ctypes.c_int(1)
        for attr in (20, 19):
            res = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)
            )
            if res == 0:
                break
    except Exception:
        pass


def _fmt_route(path):
    return " → ".join(path) if path else "No reachable gateway"


class WSNVisualizer:
    """Reusable Sentinel OT WSN visualization window attached to WSNBackgroundWorker."""

    def __init__(self, master, worker, on_close=None):
        self.master = master
        self.worker = worker
        self._on_close = on_close

        self.window = tk.Toplevel(master)
        self.window.title("Sentinel OT — WSN Live Network Visualizer")
        self.window.geometry("1320x840")
        self.window.minsize(1060, 700)
        self.window.configure(bg=COLORS["bg"])
        _apply_windows_dark_titlebar(self.window)

        self._closed = False
        self._poll_job = None
        self._anim_job = None

        # Interactive viewport & inspection state
        self._zoom = 1.0
        self._pan_x = 0.0
        self._pan_y = 0.0
        self._drag_origin = None
        self._node_coords = {}
        self._edge_lines = {}
        self._selected_node = "S1"
        self._selected_link = None

        # Display controls
        self.route_mode = tk.StringVar(value="Compare: Normal vs Operational")
        self.sensor_var = tk.StringVar(value="S1")
        self.anim_enabled = tk.BooleanVar(value=True)

        # Snapshot & lightweight packet animation state
        self._snapshot = None
        self._last_render_key = None
        self._anim_rng = random.Random(2026)
        self._packets = {}

        self._build_ui()
        self.window.protocol("WM_DELETE_WINDOW", self.close)

        # Immediate initial sync + periodic poll & animation loop on main thread
        self.refresh_from_worker()
        self._schedule_poll()
        self._schedule_anim()

    # ----------------------------------------
    # PUBLIC LIFECYCLE HELPERS
    # ----------------------------------------

    def is_open(self):
        if self._closed:
            return False
        try:
            return bool(self.window.winfo_exists())
        except tk.TclError:
            return False

    def focus(self):
        if not self.is_open():
            return
        try:
            self.window.deiconify()
            self.window.lift()
            self.window.focus_force()
        except tk.TclError:
            pass

    def close(self):
        """Close visualizer window cleanly WITHOUT stopping the WSN worker."""
        if self._closed:
            return
        self._closed = True
        for job_attr in ("_poll_job", "_anim_job"):
            job = getattr(self, job_attr, None)
            if job is not None:
                try:
                    self.window.after_cancel(job)
                except Exception:
                    pass
                setattr(self, job_attr, None)
        try:
            if self.window.winfo_exists():
                self.window.destroy()
        except tk.TclError:
            pass
        if self._on_close is not None:
            try:
                self._on_close()
            except Exception:
                pass

    # ----------------------------------------
    # UI CONSTRUCTION
    # ----------------------------------------

    def _make_card(self, parent, bg=None, accent=None):
        cbg = bg or COLORS["card"]
        outer = tk.Frame(
            parent,
            bg=cbg,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            bd=0,
        )
        bar = None
        if accent is not None:
            bar = tk.Frame(outer, bg=accent, height=2)
            bar.pack(fill="x", side="top")
        body = tk.Frame(outer, bg=cbg)
        body.pack(fill="both", expand=True)
        return outer, body, bar

    def _make_pill(self, parent, text, fg, bg, padx=8, pady=2):
        return tk.Label(
            parent,
            text=text,
            bg=bg,
            fg=fg,
            font=(UI_FONT, 8, "bold"),
            padx=padx,
            pady=pady,
        )

    def _build_ui(self):
        self.window.grid_columnconfigure(0, weight=1)
        self.window.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_kpi_bar()
        self._build_tabs()
        self._build_bottom_strip()

    def _build_header(self):
        bar = tk.Frame(self.window, bg=COLORS["bg_secondary"])
        bar.grid(row=0, column=0, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)

        inner = tk.Frame(bar, bg=COLORS["bg_secondary"])
        inner.grid(row=0, column=0, columnspan=2, sticky="ew", padx=14, pady=7)
        inner.grid_columnconfigure(1, weight=1)

        brand = tk.Frame(inner, bg=COLORS["bg_secondary"])
        brand.grid(row=0, column=0, sticky="w")
        tk.Frame(brand, bg=COLORS["accent"], width=4, height=28).pack(
            side="left", fill="y", padx=(0, 10)
        )
        tk.Label(
            brand, text="SENTINEL", bg=COLORS["bg_secondary"], fg=COLORS["text"],
            font=(UI_FONT, 12, "bold"),
        ).pack(side="left")
        tk.Label(
            brand, text=" OT", bg=COLORS["bg_secondary"], fg=COLORS["accent"],
            font=(UI_FONT, 12, "bold"),
        ).pack(side="left")
        tk.Label(
            brand, text="  |  WSN Network Visualizer", bg=COLORS["bg_secondary"],
            fg=COLORS["text_secondary"], font=(UI_FONT, 10, "bold"),
        ).pack(side="left")

        right = tk.Frame(inner, bg=COLORS["bg_secondary"])
        right.grid(row=0, column=2, sticky="e")

        self.hdr_state_pill = self._make_pill(
            right, "● STANDBY", COLORS["text_secondary"], COLORS["elevated"]
        )
        self.hdr_state_pill.pack(side="left", padx=(0, 6))

        self.hdr_fresh_pill = self._make_pill(
            right, "STANDBY", COLORS["text_muted"], COLORS["elevated"]
        )
        self.hdr_fresh_pill.pack(side="left", padx=(0, 10))

        self.hdr_meta_lbl = tk.Label(
            right,
            text="Run: —  ·  Batch: —  ·  Updated: —",
            bg=COLORS["bg_secondary"],
            fg=COLORS["text_secondary"],
            font=(MONO_FONT, 8),
        )
        self.hdr_meta_lbl.pack(side="left")

        tk.Frame(bar, bg=COLORS["border"], height=1).grid(
            row=1, column=0, columnspan=2, sticky="ew"
        )

    def _build_kpi_bar(self):
        strip = tk.Frame(self.window, bg=COLORS["bg"])
        strip.grid(row=1, column=0, sticky="ew", padx=14, pady=(8, 6))

        kpi_specs = [
            ("op_pdr", "OPERATIONAL PDR", COLORS["accent"]),
            ("unprot_pdr", "UNPROTECTED PDR", COLORS["text_secondary"]),
            ("loss_pct", "PACKET LOSS", COLORS["warning"]),
            ("latency", "AVG LATENCY", COLORS["accent_alt"]),
            ("bad_links", "ABNORMAL LINKS", COLORS["warning"]),
            ("rerouted", "REROUTED SENSORS", COLORS["success"]),
            ("no_path", "NO-PATH SENSORS", COLORS["critical"]),
            ("batch", "CURRENT BATCH", COLORS["accent"]),
        ]
        self.kpi_cards = {}
        for idx, (key, title, accent) in enumerate(kpi_specs):
            strip.grid_columnconfigure(idx, weight=1, uniform="vkpi")
            padx = (0, 4) if idx == 0 else (4, 0) if idx == len(kpi_specs) - 1 else (4, 4)
            outer, body, bar = self._make_card(strip, accent=accent)
            outer.grid(row=0, column=idx, sticky="nsew", padx=padx)

            tk.Label(
                body, text=title, bg=COLORS["card"], fg=COLORS["text_muted"],
                font=(UI_FONT, 7, "bold"), anchor="w",
            ).pack(fill="x", padx=8, pady=(5, 0))

            val = tk.Label(
                body, text="—", bg=COLORS["card"], fg=COLORS["text"],
                font=(MONO_FONT, 12, "bold"), anchor="w",
            )
            val.pack(fill="x", padx=8, pady=(1, 5))
            self.kpi_cards[key] = {"val": val, "bar": bar}

    def _build_tabs(self):
        outer, body, _ = self._make_card(self.window, bg=COLORS["bg_secondary"])
        outer.grid(row=2, column=0, sticky="nsew", padx=14, pady=(0, 6))

        self.notebook = ttk.Notebook(body, style="Dark.TNotebook")
        self.notebook.pack(fill="both", expand=True)

        self.tab_topology = tk.Frame(self.notebook, bg=COLORS["bg_secondary"])
        self.tab_routing = tk.Frame(self.notebook, bg=COLORS["bg_secondary"])
        self.tab_compare = tk.Frame(self.notebook, bg=COLORS["bg_secondary"])
        self.tab_history = tk.Frame(self.notebook, bg=COLORS["bg_secondary"])

        self.notebook.add(self.tab_topology, text="  Live Topology  ")
        self.notebook.add(self.tab_routing, text="  Routing Analysis  ")
        self.notebook.add(self.tab_compare, text="  Scenario Comparison  ")
        self.notebook.add(self.tab_history, text="  Performance History  ")

        self._build_topology_tab()
        self._build_routing_tab()
        self._build_compare_tab()
        self._build_history_tab()

    def _build_topology_tab(self):
        self.tab_topology.grid_columnconfigure(0, weight=7)
        self.tab_topology.grid_columnconfigure(1, weight=3)
        self.tab_topology.grid_rowconfigure(0, weight=1)

        # Left: Map panel
        map_wrap = tk.Frame(self.tab_topology, bg=COLORS["bg_secondary"])
        map_wrap.grid(row=0, column=0, sticky="nsew", padx=(8, 4), pady=8)
        map_wrap.grid_columnconfigure(0, weight=1)
        map_wrap.grid_rowconfigure(1, weight=1)

        # Map toolbar
        tb = tk.Frame(map_wrap, bg=COLORS["elevated"])
        tb.grid(row=0, column=0, sticky="ew")

        tb_in = tk.Frame(tb, bg=COLORS["elevated"])
        tb_in.pack(fill="x", padx=8, pady=5)

        tk.Label(
            tb_in, text="Routes:", bg=COLORS["elevated"], fg=COLORS["text_secondary"],
            font=(UI_FONT, 8),
        ).pack(side="left", padx=(0, 4))

        mode_box = ttk.Combobox(
            tb_in,
            textvariable=self.route_mode,
            values=[
                "Compare: Normal vs Operational",
                "Operational (Live)",
                "Normal Baseline",
            ],
            state="readonly",
            style="Dark.TCombobox",
            width=29,
        )
        mode_box.pack(side="left", padx=(0, 8))
        mode_box.bind("<<ComboboxSelected>>", lambda _e: self._draw_topology())

        tk.Label(
            tb_in, text="Sensor:", bg=COLORS["elevated"], fg=COLORS["text_secondary"],
            font=(UI_FONT, 8),
        ).pack(side="left", padx=(0, 4))

        self.sensor_combo = ttk.Combobox(
            tb_in,
            textvariable=self.sensor_var,
            values=["S1"],
            state="readonly",
            style="Dark.TCombobox",
            width=7,
        )
        self.sensor_combo.pack(side="left", padx=(0, 8))
        self.sensor_combo.bind("<<ComboboxSelected>>", self._on_sensor_combo)

        ttk.Button(
            tb_in, text="Zoom +", style="Compact.TButton", command=lambda: self._zoom_by(1.18)
        ).pack(side="left", padx=(0, 3))
        ttk.Button(
            tb_in, text="Zoom −", style="Compact.TButton", command=lambda: self._zoom_by(1 / 1.18)
        ).pack(side="left", padx=(0, 3))
        ttk.Button(
            tb_in, text="Reset View", style="Compact.TButton", command=self.reset_view
        ).pack(side="left", padx=(0, 8))

        self.anim_btn = ttk.Button(
            tb_in, text="Packets: ON", style="Compact.TButton", command=self._toggle_anim
        )
        self.anim_btn.pack(side="right")

        # Main interactive topology canvas
        self.map_canvas = tk.Canvas(
            map_wrap,
            bg="#09101C",
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            cursor="hand2",
        )
        self.map_canvas.grid(row=1, column=0, sticky="nsew")
        self.map_canvas.bind("<Configure>", lambda _e: self._draw_topology())
        self.map_canvas.bind("<Button-1>", self._on_canvas_click)
        self.map_canvas.bind("<B1-Motion>", self._on_canvas_drag)
        self.map_canvas.bind("<ButtonRelease-1>", self._on_canvas_release)
        self.map_canvas.bind("<MouseWheel>", self._on_mouse_wheel)

        # Compact legend bar under map
        leg = tk.Frame(map_wrap, bg=COLORS["bg_secondary"])
        leg.grid(row=2, column=0, sticky="ew", pady=(4, 0))
        legend_items = [
            (COLORS["gateway"], "Gateway"),
            (COLORS["accent"], "Normal Sensor"),
            (COLORS["warning"], "Abnormal Link / Node"),
            (COLORS["critical"], "Failed Link / No Path"),
            (COLORS["success"], "Defensive Route"),
            (COLORS["accent_alt"], "Baseline Route"),
        ]
        for col_hex, label_txt in legend_items:
            item = tk.Frame(leg, bg=COLORS["bg_secondary"])
            item.pack(side="left", padx=(0, 10))
            tk.Frame(item, bg=col_hex, width=10, height=10).pack(side="left", padx=(0, 4))
            tk.Label(
                item, text=label_txt, bg=COLORS["bg_secondary"],
                fg=COLORS["text_secondary"], font=(UI_FONT, 8),
            ).pack(side="left")

        # Right: Side Inspector Panel
        side = tk.Frame(self.tab_topology, bg=COLORS["bg_secondary"], width=340)
        side.grid(row=0, column=1, sticky="nsew", padx=(4, 8), pady=8)
        side.grid_columnconfigure(0, weight=1)

        # Card 1: Selected Node & Link Inspector
        c1, b1, _ = self._make_card(side, accent=COLORS["accent"])
        c1.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        tk.Label(
            b1, text="SELECTED NODE & LINK INSPECTOR", bg=COLORS["card"],
            fg=COLORS["text_secondary"], font=(UI_FONT, 7, "bold"), anchor="w",
        ).pack(fill="x", padx=10, pady=(6, 3))
        self.node_detail_lbl = tk.Label(
            b1, text="Click any node or link on the topology map.",
            bg=COLORS["card"], fg=COLORS["text"], font=(MONO_FONT, 8),
            justify="left", anchor="nw", wraplength=310,
        )
        self.node_detail_lbl.pack(fill="x", padx=10, pady=(0, 7))

        # Card 2: Selected Sensor Route Comparison
        c2, b2, _ = self._make_card(side, accent=COLORS["success"])
        c2.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        tk.Label(
            b2, text="SELECTED SENSOR ROUTING (BASELINE vs OPERATIONAL)", bg=COLORS["card"],
            fg=COLORS["text_secondary"], font=(UI_FONT, 7, "bold"), anchor="w",
        ).pack(fill="x", padx=10, pady=(6, 3))
        self.route_detail_lbl = tk.Label(
            b2, text="Sensor: S1\nNormal Baseline: —\nPrevious Route: —\nOperational Route: —",
            bg=COLORS["card"], fg=COLORS["text"], font=(MONO_FONT, 8),
            justify="left", anchor="nw", wraplength=310,
        )
        self.route_detail_lbl.pack(fill="x", padx=10, pady=(0, 7))

        # Card 3: R5 Jamming & Recovery Status
        c3, b3, self.recovery_bar = self._make_card(side, accent=COLORS["accent_alt"])
        c3.grid(row=2, column=0, sticky="nsew")
        side.grid_rowconfigure(2, weight=1)
        tk.Label(
            b3, text="R5 DETECTION & RECOVERY STATUS", bg=COLORS["card"],
            fg=COLORS["text_secondary"], font=(UI_FONT, 7, "bold"), anchor="w",
        ).pack(fill="x", padx=10, pady=(6, 3))
        self.recovery_detail_lbl = tk.Label(
            b3, text="Monitoring in STANDBY.\nStart WSN Monitoring from Sentinel OT to stream live probes.",
            bg=COLORS["card"], fg=COLORS["text_secondary"], font=(UI_FONT, 8),
            justify="left", anchor="nw", wraplength=310,
        )
        self.recovery_detail_lbl.pack(fill="both", expand=True, padx=10, pady=(0, 8))

    def _build_routing_tab(self):
        wrap = tk.Frame(self.tab_routing, bg=COLORS["bg_secondary"])
        wrap.pack(fill="both", expand=True, padx=8, pady=8)
        wrap.grid_rowconfigure(1, weight=1)
        wrap.grid_columnconfigure(0, weight=1)

        info = tk.Label(
            wrap,
            text="Sensor routing table from the active worker snapshot — click any sensor row to focus it on Live Topology.",
            bg=COLORS["bg_secondary"], fg=COLORS["text_secondary"], font=(UI_FONT, 8), anchor="w",
        )
        info.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 5))

        cols = [
            ("Sensor", 70, "center"),
            ("Status", 95, "center"),
            ("Gateway", 85, "center"),
            ("Baseline Route", 250, "w"),
            ("Operational Route (SIEM)", 270, "w"),
            ("Op PDR %", 80, "center"),
            ("Unprot %", 80, "center"),
            ("Latency ms", 85, "center"),
        ]
        self.routing_table = ttk.Treeview(
            wrap,
            columns=[c[0] for c in cols],
            show="headings",
            style="Dark.Treeview",
            selectmode="browse",
        )
        for name, width, anchor in cols:
            self.routing_table.heading(name, text=name.upper(), anchor=anchor)
            self.routing_table.column(name, width=width, minwidth=65, stretch=(width >= 200), anchor=anchor)

        ys = ttk.Scrollbar(wrap, orient="vertical", command=self.routing_table.yview, style="Dark.Vertical.TScrollbar")
        xs = ttk.Scrollbar(wrap, orient="horizontal", command=self.routing_table.xview, style="Dark.Horizontal.TScrollbar")
        self.routing_table.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)

        self.routing_table.grid(row=1, column=0, sticky="nsew")
        ys.grid(row=1, column=1, sticky="ns")
        xs.grid(row=2, column=0, sticky="ew")

        self.routing_table.tag_configure("normal", background=COLORS["row_even"], foreground=COLORS["text"])
        self.routing_table.tag_configure("rerouted", background=COLORS["success_bg"], foreground=COLORS["success"])
        self.routing_table.tag_configure("nopath", background=COLORS["critical_bg"], foreground="#FCA5A5")
        self.routing_table.bind("<<TreeviewSelect>>", self._on_routing_row_select)

    def _build_compare_tab(self):
        wrap = tk.Frame(self.tab_compare, bg=COLORS["bg_secondary"])
        wrap.pack(fill="both", expand=True, padx=8, pady=8)
        wrap.grid_rowconfigure(1, weight=1)

        tk.Label(
            wrap,
            text="Single-source comparison derived directly from the active worker batch (no duplicate simulation or SIEM events):",
            bg=COLORS["bg_secondary"], fg=COLORS["text_secondary"], font=(UI_FONT, 8), anchor="w",
        ).grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 6))

        specs = [
            ("normal", "1. NORMAL BASELINE (REFERENCE)", COLORS["accent"]),
            ("unprotected", "2. UNPROTECTED (NORMAL ROUTES UNDER CURRENT LINKS)", COLORS["warning"]),
            ("operational", "3. OBSERVATION-DRIVEN DEFENSE (SIEM R5 DIJKSTRA)", COLORS["success"]),
        ]
        self.compare_panels = {}
        for col, (key, title, accent) in enumerate(specs):
            wrap.grid_columnconfigure(col, weight=1, uniform="cmp")
            padx = (0, 4) if col == 0 else (4, 0) if col == 2 else (4, 4)
            outer, body, _ = self._make_card(wrap, accent=accent)
            outer.grid(row=1, column=col, sticky="nsew", padx=padx)

            tk.Label(
                body, text=title, bg=COLORS["card"], fg=accent,
                font=(UI_FONT, 8, "bold"), anchor="w",
            ).pack(fill="x", padx=8, pady=(6, 2))

            stat_lbl = tk.Label(
                body, text="Awaiting telemetry...", bg=COLORS["card"],
                fg=COLORS["text_secondary"], font=(MONO_FONT, 8), anchor="w",
            )
            stat_lbl.pack(fill="x", padx=8, pady=(0, 4))

            c = tk.Canvas(
                body, bg="#09101C", highlightthickness=1, highlightbackground=COLORS["border"]
            )
            c.pack(fill="both", expand=True, padx=8, pady=(0, 8))
            c.bind("<Configure>", lambda _e: self._draw_compare_panels())
            self.compare_panels[key] = {"canvas": c, "stat": stat_lbl}

    def _build_history_tab(self):
        wrap = tk.Frame(self.tab_history, bg=COLORS["bg_secondary"])
        wrap.pack(fill="both", expand=True, padx=8, pady=8)
        wrap.grid_rowconfigure(0, weight=1)
        wrap.grid_columnconfigure(0, weight=1)

        cols = [
            ("Batch", 65, "center"),
            ("State", 110, "center"),
            ("Op PDR %", 85, "center"),
            ("Unprot PDR %", 95, "center"),
            ("Loss %", 75, "center"),
            ("Latency ms", 90, "center"),
            ("Bad Links", 85, "center"),
            ("Rerouted", 85, "center"),
            ("No Path", 80, "center"),
        ]
        self.history_table = ttk.Treeview(
            wrap,
            columns=[c[0] for c in cols],
            show="headings",
            style="Dark.Treeview",
            selectmode="browse",
        )
        for name, width, anchor in cols:
            self.history_table.heading(name, text=name.upper(), anchor=anchor)
            self.history_table.column(name, width=width, minwidth=60, stretch=True, anchor=anchor)

        ys = ttk.Scrollbar(wrap, orient="vertical", command=self.history_table.yview, style="Dark.Vertical.TScrollbar")
        self.history_table.configure(yscrollcommand=ys.set)
        self.history_table.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")

    def _build_bottom_strip(self):
        strip = tk.Frame(self.window, bg=COLORS["bg"], height=150)
        strip.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 10))
        strip.grid_columnconfigure(0, weight=4, uniform="bot")
        strip.grid_columnconfigure(1, weight=4, uniform="bot")
        strip.grid_columnconfigure(2, weight=3, uniform="bot")

        # PDR Chart
        c_pdr, b_pdr, _ = self._make_card(strip, accent=COLORS["accent"])
        c_pdr.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        pdr_hdr = tk.Frame(b_pdr, bg=COLORS["card"])
        pdr_hdr.pack(fill="x", padx=8, pady=(4, 1))
        tk.Label(
            pdr_hdr, text="PDR HISTORY (%)", bg=COLORS["card"], fg=COLORS["text_secondary"],
            font=(UI_FONT, 7, "bold"),
        ).pack(side="left")
        tk.Label(
            pdr_hdr, text="■ Operational   --- Unprotected", bg=COLORS["card"],
            fg=COLORS["text_muted"], font=(UI_FONT, 7),
        ).pack(side="right")
        self.pdr_canvas = tk.Canvas(b_pdr, bg="#09101C", height=112, highlightthickness=0)
        self.pdr_canvas.pack(fill="both", expand=True, padx=8, pady=(2, 6))
        self.pdr_canvas.bind("<Configure>", lambda _e: self._draw_charts())

        # Latency Chart
        c_lat, b_lat, _ = self._make_card(strip, accent=COLORS["accent_alt"])
        c_lat.grid(row=0, column=1, sticky="nsew", padx=(4, 4))
        lat_hdr = tk.Frame(b_lat, bg=COLORS["card"])
        lat_hdr.pack(fill="x", padx=8, pady=(4, 1))
        tk.Label(
            lat_hdr, text="AVG LATENCY HISTORY (ms)", bg=COLORS["card"], fg=COLORS["text_secondary"],
            font=(UI_FONT, 7, "bold"),
        ).pack(side="left")
        tk.Label(
            lat_hdr, text="■ Operational   --- Unprotected", bg=COLORS["card"],
            fg=COLORS["text_muted"], font=(UI_FONT, 7),
        ).pack(side="right")
        self.lat_canvas = tk.Canvas(b_lat, bg="#09101C", height=112, highlightthickness=0)
        self.lat_canvas.pack(fill="both", expand=True, padx=8, pady=(2, 6))
        self.lat_canvas.bind("<Configure>", lambda _e: self._draw_charts())

        # Packet & Rerouting Statistics
        c_stat, b_stat, _ = self._make_card(strip, accent=COLORS["success"])
        c_stat.grid(row=0, column=2, sticky="nsew", padx=(4, 0))
        tk.Label(
            b_stat, text="PACKET & REROUTING STATS", bg=COLORS["card"],
            fg=COLORS["text_secondary"], font=(UI_FONT, 7, "bold"), anchor="w",
        ).pack(fill="x", padx=8, pady=(5, 2))
        self.bottom_stats_lbl = tk.Label(
            b_stat,
            text="Sent / Rx / Lost: —\nProbe Packets: —\nBaseline PDR: —\nRerouted / Blocked: —",
            bg=COLORS["card"], fg=COLORS["text"], font=(MONO_FONT, 8),
            justify="left", anchor="nw",
        )
        self.bottom_stats_lbl.pack(fill="both", expand=True, padx=8, pady=(0, 6))

    # ----------------------------------------
    # POLLING & SNAPSHOT APPLICATION (MAIN THREAD)
    # ----------------------------------------

    def _schedule_poll(self):
        if not self.is_open():
            return
        self._poll_job = self.window.after(POLL_INTERVAL_MS, self._poll_tick)

    def _poll_tick(self):
        if not self.is_open():
            return
        self.refresh_from_worker()
        self._schedule_poll()

    def refresh_from_worker(self):
        if not self.is_open():
            return
        snap = self.worker.visualizer_snapshot()
        self._snapshot = snap

        # Keep sensor selector populated with actual topology sensors
        sensors = [n for n in snap["nodes"] if n.startswith("S")]
        if sensors:
            cur_vals = tuple(self.sensor_combo.cget("values"))
            if cur_vals != tuple(sensors):
                self.sensor_combo.configure(values=sensors)
            if self._selected_node not in snap["nodes"]:
                self._selected_node = sensors[0]
            if self.sensor_var.get() not in sensors:
                self.sensor_var.set(sensors[0])

        self._update_header_and_kpis(snap)
        self._update_inspector(snap)

        render_key = (
            snap["phase"], snap["monitoring_state"], snap["batch"], snap["run_id"],
            snap["jamming_active"], snap["is_stale"], len(snap["history"]),
            self._selected_node, self._selected_link, self.route_mode.get(),
        )
        if render_key != self._last_render_key:
            self._last_render_key = render_key
            self._draw_topology()
            self._update_routing_table(snap)
            self._draw_compare_panels()
            self._update_history_table(snap)
            self._draw_charts()

    def _state_style(self, state):
        mapping = {
            "STANDBY": (COLORS["text_secondary"], COLORS["elevated"]),
            "STARTING": (COLORS["accent"], COLORS["accent_bg"]),
            "CALIBRATING": (COLORS["accent"], COLORS["accent_bg"]),
            "MONITORING": (COLORS["success"], COLORS["success_bg"]),
            "NORMAL": (COLORS["success"], COLORS["success_bg"]),
            "OBSERVING": (COLORS["warning"], COLORS["warning_bg"]),
            "RESPONDING": (COLORS["warning"], COLORS["warning_bg"]),
            "PARTIAL": (COLORS["warning"], COLORS["warning_bg"]),
            "DEGRADED": (COLORS["critical"], COLORS["critical_bg"]),
            "MITIGATED": (COLORS["accent"], COLORS["accent_bg"]),
            "RESOLVED": (COLORS["success"], COLORS["success_bg"]),
            "ERROR": (COLORS["critical"], COLORS["critical_bg"]),
        }
        return mapping.get(state, (COLORS["text_secondary"], COLORS["elevated"]))

    def _update_header_and_kpis(self, snap):
        state = snap["monitoring_state"]
        fg, bg = self._state_style(state)
        self.hdr_state_pill.configure(text=f"● {state}", fg=fg, bg=bg)

        tel = snap["telemetry"]
        if snap["running"] and snap["phase"] == "MONITORING" and tel is not None and not snap["is_stale"]:
            self.hdr_fresh_pill.configure(text="LIVE", fg=COLORS["success"], bg=COLORS["success_bg"])
        elif snap["is_stale"]:
            self.hdr_fresh_pill.configure(text="HISTORICAL / STALE", fg=COLORS["warning"], bg=COLORS["warning_bg"])
        elif snap["running"]:
            self.hdr_fresh_pill.configure(text=snap["phase"], fg=COLORS["accent"], bg=COLORS["accent_bg"])
        else:
            self.hdr_fresh_pill.configure(text="STANDBY", fg=COLORS["text_muted"], bg=COLORS["elevated"])

        run_short = snap["run_id"][:8] if snap["run_id"] else "—"
        batch_txt = f"#{snap['batch']}" if snap["batch"] else "—"
        upd_txt = (
            datetime.fromtimestamp(snap["updated_at"], timezone.utc).strftime("%H:%M:%S UTC")
            if snap["updated_at"]
            else "—"
        )
        self.hdr_meta_lbl.configure(
            text=f"Run: {run_short}  ·  Batch: {batch_txt}  ·  Updated: {upd_txt}"
        )

        # KPI cards — NEVER show fabricated zero values when telemetry is unavailable
        if tel is None:
            for key in self.kpi_cards:
                self.kpi_cards[key]["val"].configure(text="—", fg=COLORS["text_muted"])
            self.bottom_stats_lbl.configure(
                text="Sent / Rx / Lost: —\nProbe Packets: —\nBaseline PDR: —\nRerouted / Blocked: —"
            )
            return

        sent = tel.get("sent", 0)
        lost = tel.get("lost", 0)
        loss_pct = (100.0 * lost / sent) if sent else 0.0
        lat = tel.get("latency")

        self.kpi_cards["op_pdr"]["val"].configure(
            text=f"{tel['pdr']:.1f}%",
            fg=COLORS["success"] if tel["pdr"] >= 90 else COLORS["warning"] if tel["pdr"] >= 60 else COLORS["critical"],
        )
        self.kpi_cards["unprot_pdr"]["val"].configure(
            text=f"{tel['unprotected_pdr']:.1f}%", fg=COLORS["text"]
        )
        self.kpi_cards["loss_pct"]["val"].configure(
            text=f"{loss_pct:.1f}%",
            fg=COLORS["success"] if loss_pct < 5 else COLORS["warning"] if loss_pct < 25 else COLORS["critical"],
        )
        self.kpi_cards["latency"]["val"].configure(
            text=f"{lat:.1f} ms" if lat is not None else "N/A",
            fg=COLORS["text"] if lat is not None else COLORS["critical"],
        )
        bad_c = tel.get("bad_link_count", 0)
        self.kpi_cards["bad_links"]["val"].configure(
            text=str(bad_c), fg=COLORS["warning"] if bad_c else COLORS["success"]
        )
        rer_c = tel.get("rerouted", 0)
        self.kpi_cards["rerouted"]["val"].configure(
            text=str(rer_c), fg=COLORS["success"] if rer_c else COLORS["text"]
        )
        np_c = tel.get("no_path", 0)
        self.kpi_cards["no_path"]["val"].configure(
            text=str(np_c), fg=COLORS["critical"] if np_c else COLORS["success"]
        )
        self.kpi_cards["batch"]["val"].configure(text=f"#{snap['batch']}", fg=COLORS["accent"])

        base_pdr = tel.get("baseline_pdr")
        base_lat = tel.get("baseline_latency")
        base_str = (
            f"{base_pdr:.1f}% / {base_lat:.1f} ms"
            if base_pdr is not None and base_lat is not None
            else "—"
        )
        self.bottom_stats_lbl.configure(
            text=(
                f"Sent / Rx / Lost: {sent} / {tel.get('received', 0)} / {lost}\n"
                f"Probe Packets:    {tel.get('probe_packets', 0)} (40/link)\n"
                f"Baseline Ref:     {base_str}\n"
                f"Rerouted / NoPath:{rer_c} / {np_c}"
            )
        )

    def _update_inspector(self, snap):
        node = self._selected_node
        edges = snap["edges"]
        neighbors = sorted(
            b if a == node else a for a, b in edges if a == node or b == node
        )
        bad_set = set(snap["bad_links"])
        fail_set = set(snap["failed_links"])
        obs_links = snap["observed_links"]
        base_links = snap["baseline_links"]

        # Node details
        is_gw = node.startswith("Gateway")
        ntype = "Gateway" if is_gw else "Sensor"
        if is_gw:
            nstatus = "Gateway Sink"
        elif node in snap["no_path_sensors"]:
            nstatus = "NO PATH (Isolated)"
        elif node in snap["rerouted_sensors"]:
            nstatus = "REROUTED (Defense Active)"
        elif any(tuple(sorted((node, nb))) in bad_set for nb in neighbors):
            nstatus = "Adjacent Abnormal Link"
        else:
            nstatus = "Normal"

        lines = [
            f"Node: {node} ({ntype})  |  {nstatus}",
            f"Neighbors ({len(neighbors)}): {', '.join(neighbors[:8])}{'...' if len(neighbors) > 8 else ''}",
        ]

        # Selected link OR top incident link measurements
        if self._selected_link and self._selected_link in obs_links:
            lk = self._selected_link
            r = obs_links[lk]
            b = base_links.get(lk)
            lat_s = f"{r['latency']:.1f}ms" if r["latency"] is not None else "LOST"
            base_s = f"base {b['pdr']:.0f}%/{b['latency']:.1f}ms" if b else ""
            lstate = "FAILED" if lk in fail_set else "ABNORMAL" if lk in bad_set else "OK"
            lines.append(f"Link {lk[0]}–{lk[1]} [{lstate}]: {r['received']}/{r['sent']} ({r['pdr']:.0f}%), {lat_s}")
            if base_s:
                lines.append(f"  Calibration: {base_s}")
        elif obs_links:
            lines.append("Incident Links (observed probes):")
            shown = 0
            for nb in neighbors:
                lk = tuple(sorted((node, nb)))
                if lk in obs_links:
                    r = obs_links[lk]
                    tag = "FAIL" if lk in fail_set else "BAD" if lk in bad_set else "OK"
                    lat_s = f"{r['latency']:.0f}ms" if r["latency"] is not None else "—"
                    lines.append(f"  {node}–{nb}: {r['pdr']:.0f}% | {lat_s} [{tag}]")
                    shown += 1
                    if shown >= 3:
                        break
        else:
            lines.append("Link measurements: awaiting calibration")

        self.node_detail_lbl.configure(text="\n".join(lines))

        # Selected sensor route comparison
        sensor = self.sensor_var.get()
        norm_p = snap["normal_routes"].get(sensor)
        prev_p = snap["previous_routes"].get(sensor)
        op_p = snap["operational_routes"].get(sensor) if snap["operational_routes"] else norm_p
        gw = op_p[-1] if op_p else "None (Blocked)"

        ps = snap["per_sensor"].get(sensor)
        ups = snap["unprotected_per_sensor"].get(sensor)
        if ps and ups:
            deliv = (
                f"Operational: {ps['received']}/{ps['sent']} ({ps['pdr']:.1f}%)\n"
                f"Unprotected: {ups['received']}/{ups['sent']} ({ups['pdr']:.1f}%)"
            )
        else:
            deliv = "Delivery: awaiting telemetry"

        self.route_detail_lbl.configure(
            text=(
                f"Sensor: {sensor}   |   Gateway: {gw}\n"
                f"Baseline:    {_fmt_route(norm_p)}\n"
                f"Previous:    {_fmt_route(prev_p) if prev_p else '—'}\n"
                f"Operational: {_fmt_route(op_p)}\n"
                f"{deliv}"
            )
        )

        # Recovery & R5 details
        rec = snap["recovery"]
        state = snap["monitoring_state"]
        fg, _ = self._state_style(state)
        self.recovery_bar.configure(bg=fg)
        if snap["phase"] == "ERROR":
            self.recovery_detail_lbl.configure(
                text=f"Worker Error:\n{snap['error']}", fg=COLORS["critical"]
            )
        elif rec is None:
            self.recovery_detail_lbl.configure(
                text=(
                    f"State: {state}\n"
                    f"Jamming Injected: {'YES' if snap['jamming_active'] else 'NO'}\n"
                    "Start WSN Monitoring in Sentinel OT to calibrate 5 clean baseline batches."
                ),
                fg=COLORS["text_secondary"],
            )
        else:
            inc_s = rec["incident_id"][:8] if rec["incident_id"] else "None"
            self.recovery_detail_lbl.configure(
                text=(
                    f"Lifecycle State:  {state}"
                    f"{' (STALE)' if snap['is_stale'] else ''}\n"
                    f"R5 Defense Active:{' YES' if rec['defense_active'] else ' NO'}   (Inc: {inc_s})\n"
                    f"Bad Streak:       {rec['bad_streak']} / {rec['persistence_required']} batches\n"
                    f"Healthy Streak:   {rec['good_streak']} / {rec['recovery_required']} batches\n"
                    f"PDR Improved:     {'YES' if rec['pdr_improved'] else 'NO'}\n"
                    f"Alt Routes Found: {len(snap['rerouted_sensors'])} rerouted · {len(snap['no_path_sensors'])} no-path\n"
                    f"Abnormal Links:   {'REMAIN (' + str(len(snap['bad_links'])) + ')' if rec['abnormal_remain'] else 'CLEARED (0)'}"
                ),
                fg=COLORS["text"],
            )

    # ----------------------------------------
    # TOPOLOGY MAP RENDERING, ZOOM & PAN
    # ----------------------------------------

    def _to_canvas_xy(self, canvas, pos_map, use_view_transform=True):
        w = max(canvas.winfo_width(), 200)
        h = max(canvas.winfo_height(), 160)
        base_scale = max(0.2, min((w - 56) / 100.0, (h - 56) / 100.0))
        scale = base_scale * (self._zoom if use_view_transform else 1.0)
        ox = w / 2.0 + (self._pan_x if use_view_transform else 0.0)
        oy = h / 2.0 + (self._pan_y if use_view_transform else 0.0)
        coords = {
            n: (ox + (x - 50.0) * scale, oy - (y - 50.0) * scale)
            for n, (x, y) in pos_map.items()
        }
        return coords, scale, ox, oy

    def _draw_topology(self):
        snap = self._snapshot
        c = self.map_canvas
        c.delete("all")
        if not snap or not snap["positions"]:
            c.create_text(
                max(c.winfo_width(), 200) / 2,
                max(c.winfo_height(), 160) / 2,
                text="Topology unavailable.",
                fill=COLORS["text_muted"],
                font=(UI_FONT, 11),
            )
            return

        xy, scale, ox, oy = self._to_canvas_xy(c, snap["positions"], use_view_transform=True)
        self._node_coords = xy
        self._edge_lines = {}

        # Subtle background grid
        w, h = max(c.winfo_width(), 200), max(c.winfo_height(), 160)
        for gx in range(0, 101, 20):
            x = ox + (gx - 50.0) * scale
            c.create_line(x, 0, x, h, fill="#111B2D", width=1)
        for gy in range(0, 101, 20):
            y = oy - (gy - 50.0) * scale
            c.create_line(0, y, w, y, fill="#111B2D", width=1)

        # Simulated jamming zone overlay (clearly visual only; Monitor never reads this)
        if snap["jamming_active"] and snap["jammer_centers"]:
            radius_px = snap["jamming_config"]["radius"] * scale
            for cx, cy in snap["jammer_centers"]:
                jx = ox + (cx - 50.0) * scale
                jy = oy - (cy - 50.0) * scale
                c.create_oval(
                    jx - radius_px, jy - radius_px, jx + radius_px, jy + radius_px,
                    fill="#2B1424", outline=COLORS["critical"], width=1.5, dash=(5, 4),
                )
                c.create_text(
                    jx, jy - radius_px - 10,
                    text="Simulated Interference Zone",
                    fill=COLORS["critical"], font=(UI_FONT, 8, "bold"),
                )

        bad_set = set(snap["bad_links"])
        fail_set = set(snap["failed_links"])
        defense_on = bool(snap["recovery"] and snap["recovery"]["defense_active"])
        mode = self.route_mode.get()

        # Draw all mesh edges
        for edge in snap["edges"]:
            a, b = edge
            ax, ay = xy[a]
            bx, by = xy[b]
            if edge in fail_set:
                col, width, dash = COLORS["critical"], 2.0, (4, 3)
            elif edge in bad_set:
                col, width, dash = COLORS["warning"], 2.0, ()
            else:
                col, width, dash = COLORS["link_normal"], 1.1, ()
            if self._selected_link == edge:
                width += 2.0
            c.create_line(ax, ay, bx, by, fill=col, width=width, dash=dash)
            self._edge_lines[edge] = (ax, ay, bx, by)

        # Highlight network-wide active operational/defensive routes subtly
        op_routes = snap["operational_routes"]
        norm_routes = snap["normal_routes"]
        rerouted_set = set(snap["rerouted_sensors"])
        no_path_set = set(snap["no_path_sensors"])

        if mode in ("Operational (Live)", "Compare: Normal vs Operational") and op_routes:
            def_edges = set()
            for s in rerouted_set:
                p = op_routes.get(s)
                if p:
                    for u, v in zip(p, p[1:]):
                        def_edges.add(tuple(sorted((u, v))))
            for u, v in def_edges:
                c.create_line(*xy[u], *xy[v], fill="#1E6B42", width=2.4)

        # Highlight SELECTED SENSOR route(s) prominently
        sel_sensor = self.sensor_var.get()
        norm_path = norm_routes.get(sel_sensor)
        op_path = op_routes.get(sel_sensor) if op_routes else norm_path

        if mode in ("Normal Baseline", "Compare: Normal vs Operational") and norm_path:
            is_compare = mode == "Compare: Normal vs Operational"
            for u, v in zip(norm_path, norm_path[1:]):
                c.create_line(
                    *xy[u], *xy[v],
                    fill=COLORS["accent_alt"],
                    width=2.6 if is_compare else 3.2,
                    dash=(6, 4) if is_compare else (),
                )

        if mode in ("Operational (Live)", "Compare: Normal vs Operational") and op_path:
            for u, v in zip(op_path, op_path[1:]):
                e = tuple(sorted((u, v)))
                if e in fail_set:
                    rc, rdash = COLORS["critical"], (4, 3)
                elif e in bad_set:
                    rc, rdash = COLORS["warning"], (5, 3)
                elif defense_on or sel_sensor in rerouted_set:
                    rc, rdash = COLORS["success"], ()
                else:
                    rc, rdash = COLORS["accent"], ()
                c.create_line(*xy[u], *xy[v], fill=rc, width=3.6, dash=rdash)

        # Draw nodes (gateways + sensors)
        bad_nodes = {n for e in bad_set for n in e}
        fail_nodes = {n for e in fail_set for n in e}
        r_base = max(9, min(14, int(11 * math.sqrt(self._zoom))))

        for node in snap["nodes"]:
            x, y = xy[node]
            is_gw = node.startswith("Gateway")
            is_selected = (node == self._selected_node)

            if is_gw:
                r = r_base + 3
                if is_selected:
                    c.create_rectangle(
                        x - r - 4, y - r - 4, x + r + 4, y + r + 4,
                        outline="#FFFFFF", width=2,
                    )
                c.create_rectangle(
                    x - r, y - r, x + r, y + r,
                    fill=COLORS["gateway"],
                    outline=COLORS["critical"] if node in fail_nodes else COLORS["gateway_ring"],
                    width=2,
                )
                label = node.replace("Gateway", "GW")
                c.create_text(x, y, text=label, fill="#FFFFFF", font=(UI_FONT, 7, "bold"))
            else:
                r = r_base
                if node in no_path_set:
                    fill_col, out_col = COLORS["critical_bg"], COLORS["critical"]
                elif node in rerouted_set:
                    fill_col, out_col = COLORS["success"], "#BBF7D0"
                elif node in bad_nodes:
                    fill_col, out_col = COLORS["warning"], "#FEF3C7"
                else:
                    fill_col, out_col = COLORS["accent"], "#BAE6FD"

                if node in rerouted_set:
                    c.create_oval(
                        x - r - 4, y - r - 4, x + r + 4, y + r + 4,
                        outline=COLORS["success"], width=1.6, dash=(3, 2),
                    )
                if is_selected:
                    c.create_oval(
                        x - r - 5, y - r - 5, x + r + 5, y + r + 5,
                        outline="#FFFFFF", width=2.0,
                    )

                c.create_oval(
                    x - r, y - r, x + r, y + r,
                    fill=fill_col, outline=out_col, width=1.6,
                )
                txt_col = "#FFFFFF" if node in no_path_set else "#071320"
                c.create_text(x, y, text=node, fill=txt_col, font=(UI_FONT, 7, "bold"))

        # Watermark status on canvas when STANDBY or STALE
        if not snap["running"]:
            tag_txt = (
                "STANDBY — Displaying last recorded telemetry (STALE)"
                if snap["is_stale"]
                else "STANDBY — Reference topology (Start WSN Monitoring for live telemetry)"
            )
            c.create_text(
                10, 12, text=tag_txt, anchor="nw",
                fill=COLORS["warning"] if snap["is_stale"] else COLORS["text_secondary"],
                font=(UI_FONT, 8, "bold"),
            )

    # ----------------------------------------
    # INTERACTION: ZOOM, PAN, NODE/LINK CLICK
    # ----------------------------------------

    def _zoom_by(self, factor):
        self._zoom = max(0.6, min(2.8, self._zoom * factor))
        self._draw_topology()

    def reset_view(self):
        self._zoom = 1.0
        self._pan_x = 0.0
        self._pan_y = 0.0
        self._selected_link = None
        self._draw_topology()

    def _on_mouse_wheel(self, event):
        self._zoom_by(1.12 if event.delta > 0 else 1 / 1.12)

    def _on_canvas_click(self, event):
        self._drag_origin = (event.x, event.y, self._pan_x, self._pan_y, False)

    def _on_canvas_drag(self, event):
        if not self._drag_origin:
            return
        ox, oy, px, py, moved = self._drag_origin
        dx, dy = event.x - ox, event.y - oy
        if abs(dx) > 4 or abs(dy) > 4:
            self._pan_x = px + dx
            self._pan_y = py + dy
            self._drag_origin = (ox, oy, px, py, True)
            self._draw_topology()

    def _on_canvas_release(self, event):
        if not self._drag_origin:
            return
        moved = self._drag_origin[4]
        self._drag_origin = None
        if moved:
            return

        # Hit-test nodes first
        best_node, best_dist = None, 18.0
        for node, (nx, ny) in self._node_coords.items():
            d = math.hypot(event.x - nx, event.y - ny)
            if d < best_dist:
                best_node, best_dist = node, d

        if best_node is not None:
            self._selected_node = best_node
            self._selected_link = None
            if best_node.startswith("S"):
                self.sensor_var.set(best_node)
                self._packets.clear()
            if self._snapshot:
                self._update_inspector(self._snapshot)
            self._draw_topology()
            return

        # Hit-test edges for link inspection
        best_edge, best_ed = None, 8.0
        for edge, (ax, ay, bx, by) in self._edge_lines.items():
            d = self._point_to_segment_dist(event.x, event.y, ax, ay, bx, by)
            if d < best_ed:
                best_edge, best_ed = edge, d
        if best_edge is not None:
            self._selected_link = best_edge
            if self._snapshot:
                self._update_inspector(self._snapshot)
            self._draw_topology()

    @staticmethod
    def _point_to_segment_dist(px, py, ax, ay, bx, by):
        dx, dy = bx - ax, by - ay
        if dx == 0 and dy == 0:
            return math.hypot(px - ax, py - ay)
        t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
        return math.hypot(px - (ax + t * dx), py - (ay + t * dy))

    def _on_sensor_combo(self, _event=None):
        s = self.sensor_var.get()
        self._selected_node = s
        self._selected_link = None
        self._packets.clear()
        if self._snapshot:
            self._update_inspector(self._snapshot)
            self._draw_topology()

    def _on_routing_row_select(self, _event=None):
        sel = self.routing_table.selection()
        if not sel:
            return
        sensor = sel[0]
        self._selected_node = sensor
        self.sensor_var.set(sensor)
        self._selected_link = None
        self._packets.clear()
        if self._snapshot:
            self._update_inspector(self._snapshot)
            self._draw_topology()

    def _toggle_anim(self):
        new_val = not self.anim_enabled.get()
        self.anim_enabled.set(new_val)
        self.anim_btn.configure(text="Packets: ON" if new_val else "Packets: OFF")
        if not new_val:
            self.map_canvas.delete("packet")

    # ----------------------------------------
    # LIGHTWEIGHT PACKET ANIMATION (WORKER-DRIVEN)
    # ----------------------------------------

    def _schedule_anim(self):
        if not self.is_open():
            return
        self._anim_job = self.window.after(ANIM_INTERVAL_MS, self._animate_tick)

    def _animate_tick(self):
        if not self.is_open():
            return
        self._step_packets()
        self._schedule_anim()

    def _step_packets(self):
        c = self.map_canvas
        c.delete("packet")
        snap = self._snapshot
        if (
            not self.anim_enabled.get()
            or not snap
            or not snap["running"]
            or snap["phase"] != "MONITORING"
            or not self._node_coords
            or self.notebook.index("current") != 0
        ):
            return

        # Animate selected sensor + up to 2 rerouted sensors for visual clarity without CPU load
        op_routes = snap["operational_routes"]
        targets = [self.sensor_var.get()]
        for rs in snap["rerouted_sensors"]:
            if rs not in targets and len(targets) < 3:
                targets.append(rs)

        obs_links = snap["observed_links"]
        dt = ANIM_INTERVAL_MS / 1000.0
        active_keys = set()

        for sensor in targets:
            path = op_routes.get(sensor)
            if not path or len(path) < 2:
                self._packets.pop(sensor, None)
                continue
            active_keys.add(sensor)

            pkt = self._packets.get(sensor)
            if pkt is None or pkt["path"] != path:
                first_edge = tuple(sorted((path[0], path[1])))
                loss_prob = obs_links.get(first_edge, {}).get("loss", 0.01)
                pkt = {
                    "path": list(path),
                    "hop": 0,
                    "elapsed": 0.0,
                    "phase": "travel",
                    "drop": self._anim_rng.random() < loss_prob,
                }
                self._packets[sensor] = pkt

            pkt["elapsed"] += dt
            a, b = pkt["path"][pkt["hop"]], pkt["path"][pkt["hop"] + 1]
            if a not in self._node_coords or b not in self._node_coords:
                continue
            ax, ay = self._node_coords[a]
            bx, by = self._node_coords[b]
            edge = tuple(sorted((a, b)))
            obs = obs_links.get(edge, {})
            lat = obs.get("latency") if obs.get("latency") is not None else 120.0
            duration = 0.24 + min(lat, 500.0) / 700.0

            is_primary = (sensor == self.sensor_var.get())
            is_def = sensor in snap["rerouted_sensors"]
            pr = 4.5 if is_primary else 3.2

            if pkt["phase"] == "travel":
                end_t = 0.62 if pkt["drop"] else 1.0
                p = min(pkt["elapsed"] / duration, end_t)
                x = ax + (bx - ax) * p
                y = ay + (by - ay) * p
                col = COLORS["success"] if is_def else "#FFFFFF"
                out = COLORS["accent"] if is_primary else COLORS["success"]
                c.create_oval(
                    x - pr, y - pr, x + pr, y + pr,
                    fill=col, outline=out, width=1.5, tags="packet",
                )
                if p >= end_t:
                    if pkt["drop"]:
                        pkt["phase"] = "lost"
                        pkt["elapsed"] = 0.0
                    elif pkt["hop"] >= len(pkt["path"]) - 2:
                        pkt["phase"] = "delivered"
                        pkt["elapsed"] = 0.0
                    else:
                        pkt["hop"] += 1
                        pkt["elapsed"] = 0.0
                        na, nb = pkt["path"][pkt["hop"]], pkt["path"][pkt["hop"] + 1]
                        ne = tuple(sorted((na, nb)))
                        pkt["drop"] = self._anim_rng.random() < obs_links.get(ne, {}).get("loss", 0.01)
            elif pkt["phase"] == "lost":
                x = ax + (bx - ax) * 0.62
                y = ay + (by - ay) * 0.62
                c.create_line(x - 5, y - 5, x + 5, y + 5, fill=COLORS["critical"], width=2, tags="packet")
                c.create_line(x - 5, y + 5, x + 5, y - 5, fill=COLORS["critical"], width=2, tags="packet")
                if pkt["elapsed"] >= 0.35:
                    self._packets.pop(sensor, None)
            elif pkt["phase"] == "delivered":
                c.create_oval(
                    bx - 16, by - 16, bx + 16, by + 16,
                    outline=COLORS["success"], width=2, tags="packet",
                )
                if pkt["elapsed"] >= 0.28:
                    self._packets.pop(sensor, None)

        for old_k in list(self._packets):
            if old_k not in active_keys:
                self._packets.pop(old_k, None)

    # ----------------------------------------
    # ROUTING TABLE, 3-PANEL COMPARISON & CHARTS
    # ----------------------------------------

    def _update_routing_table(self, snap):
        tbl = self.routing_table
        prev_sel = tbl.selection()
        sensors = [n for n in snap["nodes"] if n.startswith("S")]
        norm_routes = snap["normal_routes"]
        op_routes = snap["operational_routes"]
        ps_map = snap["per_sensor"]
        ups_map = snap["unprotected_per_sensor"]
        rer_set = set(snap["rerouted_sensors"])
        np_set = set(snap["no_path_sensors"])

        existing = set(tbl.get_children())
        desired = set(sensors)
        removed = [k for k in existing if k not in desired]
        if removed:
            tbl.delete(*removed)

        for idx, s in enumerate(sensors):
            np = norm_routes.get(s)
            op = op_routes.get(s) if op_routes else np
            if s in np_set:
                st, tag = "NO PATH", "nopath"
            elif s in rer_set:
                st, tag = "REROUTED", "rerouted"
            else:
                st, tag = "NORMAL", "normal"
            gw = op[-1] if op else "—"
            ps = ps_map.get(s)
            ups = ups_map.get(s)
            op_pdr = f"{ps['pdr']:.1f}" if ps else "—"
            un_pdr = f"{ups['pdr']:.1f}" if ups else "—"
            lat_s = f"{ps['latency']:.1f}" if ps and ps.get("latency") is not None else "—"
            vals = (s, st, gw, _fmt_route(np), _fmt_route(op), op_pdr, un_pdr, lat_s)
            if s in existing:
                tbl.item(s, values=vals, tags=(tag,))
            else:
                tbl.insert("", idx, iid=s, values=vals, tags=(tag,))

        if prev_sel and prev_sel[0] in desired:
            tbl.selection_set(prev_sel)

    def _draw_compare_panels(self):
        snap = self._snapshot
        if not snap or not snap["positions"]:
            return
        tel = snap["telemetry"]
        bad_set = set(snap["bad_links"])
        fail_set = set(snap["failed_links"])
        sel_s = self.sensor_var.get()

        panel_data = {
            "normal": (
                snap["normal_routes"],
                set(),
                set(),
                f"Baseline Ref PDR: {tel['baseline_pdr']:.1f}%" if tel and tel.get("baseline_pdr") is not None else "Baseline reference topology",
                COLORS["accent"],
            ),
            "unprotected": (
                snap["normal_routes"],
                bad_set,
                fail_set,
                f"Unprotected PDR: {tel['unprotected_pdr']:.1f}% | {len(bad_set)} bad links" if tel else "Awaiting telemetry",
                COLORS["warning"],
            ),
            "operational": (
                snap["operational_routes"] or snap["normal_routes"],
                bad_set,
                fail_set,
                f"Operational PDR: {tel['pdr']:.1f}% | Rerouted: {tel['rerouted']} | {tel['state']}" if tel else "Awaiting telemetry",
                COLORS["success"],
            ),
        }

        for key, (routes, bset, fset, stat_txt, route_col) in panel_data.items():
            pinfo = self.compare_panels[key]
            pinfo["stat"].configure(text=stat_txt)
            c = pinfo["canvas"]
            c.delete("all")
            xy, _scale, _ox, _oy = self._to_canvas_xy(c, snap["positions"], use_view_transform=False)

            for e in snap["edges"]:
                a, b = e
                col = COLORS["critical"] if e in fset else COLORS["warning"] if e in bset else COLORS["link_normal"]
                c.create_line(*xy[a], *xy[b], fill=col, width=1.4 if col != COLORS["link_normal"] else 0.9)

            path = routes.get(sel_s)
            if path:
                for u, v in zip(path, path[1:]):
                    e = tuple(sorted((u, v)))
                    rc = COLORS["critical"] if e in fset else COLORS["warning"] if e in bset else route_col
                    c.create_line(*xy[u], *xy[v], fill=rc, width=2.8)

            for node in snap["nodes"]:
                x, y = xy[node]
                is_gw = node.startswith("Gateway")
                r = 10 if is_gw else 8.5
                if is_gw:
                    c.create_rectangle(x - r, y - r, x + r, y + r, fill=COLORS["gateway"], outline=COLORS["gateway_ring"])
                else:
                    n_col = COLORS["critical"] if routes.get(node) is None else COLORS["accent"]
                    c.create_oval(
                        x - r, y - r, x + r, y + r,
                        fill=n_col, outline="#FFFFFF" if node == sel_s else COLORS["bg"],
                        width=1.5 if node == sel_s else 1,
                    )
                c.create_text(
                    x, y, text=node.replace("Gateway", "GW"),
                    fill="#FFFFFF" if is_gw or routes.get(node) is None else "#071320",
                    font=(UI_FONT, 6, "bold"),
                )

    def _update_history_table(self, snap):
        tbl = self.history_table
        hist = snap["history"]
        existing = set(tbl.get_children())
        desired_ids = [f"b_{h['batch']}" for h in reversed(hist)]
        desired_set = set(desired_ids)

        removed = [k for k in existing if k not in desired_set]
        if removed:
            tbl.delete(*removed)

        for idx, h in enumerate(reversed(hist)):
            iid = f"b_{h['batch']}"
            lat_s = f"{h['latency']:.1f}" if h["latency"] is not None else "N/A"
            vals = (
                f"#{h['batch']}", h["state"], f"{h['pdr']:.1f}", f"{h['unprotected_pdr']:.1f}",
                f"{h['loss_pct']:.1f}", lat_s, h["bad_links"], h["rerouted"], h["no_path"],
            )
            if iid in existing:
                tbl.item(iid, values=vals)
            else:
                tbl.insert("", idx, iid=iid, values=vals)

    def _draw_charts(self):
        snap = self._snapshot
        hist = snap["history"] if snap else []
        self._draw_line_chart(
            self.pdr_canvas, hist, "pdr", "unprotected_pdr",
            ymin=0.0, ymax=105.0, col1=COLORS["accent"], col2=COLORS["warning"],
            unit="%",
        )
        # Dynamic latency ceiling based on real observed latency
        lats = [v for h in hist for v in (h["latency"], h["unprotected_latency"]) if v is not None]
        ymax_lat = max(50.0, max(lats) * 1.15) if lats else 100.0
        self._draw_line_chart(
            self.lat_canvas, hist, "latency", "unprotected_latency",
            ymin=0.0, ymax=ymax_lat, col1=COLORS["accent_alt"], col2=COLORS["warning"],
            unit="ms",
        )

    def _draw_line_chart(self, canvas, hist, key1, key2, ymin, ymax, col1, col2, unit):
        canvas.delete("all")
        w = max(canvas.winfo_width(), 160)
        h = max(canvas.winfo_height(), 80)
        pad_l, pad_r, pad_t, pad_b = 36, 10, 8, 18
        pw = max(10, w - pad_l - pad_r)
        ph = max(10, h - pad_t - pad_b)

        # Horizontal grid lines
        for frac in (0.0, 0.5, 1.0):
            y = pad_t + ph * (1.0 - frac)
            val = ymin + (ymax - ymin) * frac
            canvas.create_line(pad_l, y, w - pad_r, y, fill="#1A273B", width=1)
            canvas.create_text(
                pad_l - 4, y, text=f"{val:.0f}", anchor="e",
                fill=COLORS["text_muted"], font=(MONO_FONT, 7),
            )

        if not hist:
            canvas.create_text(
                pad_l + pw / 2, pad_t + ph / 2,
                text="Awaiting telemetry batches...",
                fill=COLORS["text_muted"], font=(UI_FONT, 8),
            )
            return

        points = hist[-40:]
        n = len(points)

        def to_xy(idx, val):
            x = pad_l + (pw * idx / max(1, n - 1)) if n > 1 else pad_l + pw / 2
            clamped = max(ymin, min(ymax, val))
            y = pad_t + ph * (1.0 - (clamped - ymin) / max(1e-6, ymax - ymin))
            return x, y

        # Secondary series (unprotected, dashed)
        seg2 = []
        for i, pt in enumerate(points):
            v = pt.get(key2)
            if v is not None:
                seg2.append(to_xy(i, v))
            elif len(seg2) >= 2:
                canvas.create_line(*[c for p in seg2 for c in p], fill=col2, width=1.4, dash=(4, 3))
                seg2 = []
        if len(seg2) >= 2:
            canvas.create_line(*[c for p in seg2 for c in p], fill=col2, width=1.4, dash=(4, 3))

        # Primary series (operational, solid)
        seg1 = []
        for i, pt in enumerate(points):
            v = pt.get(key1)
            if v is not None:
                seg1.append(to_xy(i, v))
            elif len(seg1) >= 2:
                canvas.create_line(*[c for p in seg1 for c in p], fill=col1, width=2.0)
                seg1 = []
        if len(seg1) >= 2:
            canvas.create_line(*[c for p in seg1 for c in p], fill=col1, width=2.0)
        elif len(seg1) == 1:
            x, y = seg1[0]
            canvas.create_oval(x - 3, y - 3, x + 3, y + 3, fill=col1, outline="")

        # X-axis batch range label
        canvas.create_text(
            pad_l, h - 5, text=f"B{points[0]['batch']}", anchor="w",
            fill=COLORS["text_muted"], font=(MONO_FONT, 7),
        )
        canvas.create_text(
            w - pad_r, h - 5, text=f"B{points[-1]['batch']} ({unit})", anchor="e",
            fill=COLORS["text_muted"], font=(MONO_FONT, 7),
        )
