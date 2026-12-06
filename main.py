
import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path
from datetime import datetime
import csv
import random
import time
import sys

from network import build_network
from simulation import (
    compare,
    path_probability,
    jammer_centers,
    JAMMING_TYPES,
    random_burst
)


# ==========================================
# COLORS AND CONFIGURATION
# ==========================================

BG, PANEL, LINE = '#0b1424', '#152238', '#34465e'
TEXT, MUTED = '#f1f5f9', '#a6b8d0'

GREEN = '#34d399'
RED = '#fb7185'
BLUE = '#60a5fa'
GOLD = '#fbbf24'
PURPLE = '#c084fc'

MODES = {
    'Normal': GREEN,
    'Jamming': RED,
    'Defense': BLUE
}

OUT = Path(__file__).resolve().parent / 'results'


# HELPER FUNCTIONS

def stamp():

    OUT.mkdir(exist_ok=True)

    return datetime.now().strftime(
        '%Y%m%d_%H%M%S_%f'
    )


def save_csv(path, rows):

    with path.open(
            'w', newline='', encoding='utf-8') as f:

        writer = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )

        writer.writeheader()
        writer.writerows(rows)


def node_stats(graph, routes, affected, original):

    return dict(

        affected=sorted(affected),

        rerouted=[
            s for s, p in routes.items()
            if p and p != original[s]
        ],

        blocked=[
            s for s, p in routes.items()
            if path_probability(graph, p) == 0
        ]
    )


def latency(value):

    return 'N/A' if value is None else f'{value:.2f}'


# ==========================================
# PDF REPORT
# ==========================================

def write_pdf(path, app):

    from matplotlib.figure import Figure
    from matplotlib.backends.backend_pdf import PdfPages
    from textwrap import fill

    rows = [
        app.results[m] for m in MODES
    ]

    sensor = app.sensor.get()

    selected = [
        r['per_sensor'][sensor] for r in rows
    ]

    targets, radius, loss, delay, kind, burst_config = app.last_settings

    fig = Figure(
        figsize=(11.7, 8.3),
        facecolor='white'
    )

    fig.text(
        .06, .94,
        'PROJECT 25 / WIRELESS SENSOR NETWORK',
        fontsize=11,
        color='#476580',
        weight='bold'
    )

    fig.text(
        .06, .88,
        'Performance comparison',
        fontsize=25,
        weight='bold',
        color=BG
    )

    n = len(app.scenarios['Normal'][1])

    fig.text(
        .06, .83,
        f'{n} sensors | '
        f'{len(app.graph)-n} gateways | '
        f'Batch {app.batch} | '
        f'{app.total_packets:,} packets per scenario',
        fontsize=11,
        color='#475569'
    )

    fig.text(
        .06, .795,
        f'{kind} | '
        f'{"ON" if app.centers else "OFF"} | '
        f'Radius {radius} | '
        f'Applied loss {app.applied_loss}% | '
        f'Delay {delay} ms',
        fontsize=10,
        color='#475569'
    )

    fig.text(
        .06, .766,
        fill(
            'Starting targets: '
            + app.short_targets(targets)
            + ' | ' + app.center_text(),
            105
        ),
        fontsize=9,
        va='top',
        color='#475569'
    )

    fig.text(
        .06, .72,
        app.timing_description() + (
            ' | ' + app.burst_status()
            if app.burst_info else ''
        ),
        fontsize=9,
        color='#475569'
    )

    # PDR CHART

    ax = fig.add_axes([.09, .43, .82, .24])

    bars = ax.bar(
        list(MODES),
        [r['pdr'] for r in rows],
        color=[
            '#16835a',
            '#c63f54',
            '#3276b8'
        ],
        width=.45
    )

    ax.bar_label(
        bars,
        fmt='%.2f%%',
        padding=4,
        fontsize=11
    )

    ax.set_ylim(0, 115)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_ylabel('Network PDR (%)')

    ax.grid(axis='y', alpha=.2)
    ax.set_axisbelow(True)

    for name in ('top', 'right'):

        ax.spines[name].set_visible(False)

    # RESULTS TABLE

    data = []

    for title, key in [
        ('Sent', 'sent'),
        ('Received', 'received'),
        ('Lost', 'lost')
    ]:

        data.append(
            [title]+[
                f"{r[key]:,}" for r in rows
            ]
        )

    data += [

        ['Packet loss (%)'] + [
            f"{100-r['pdr']:.2f}"
            for r in rows
        ],

        ['Latency (ms)'] + [
            latency(r['latency'])
            for r in rows
        ]
    ]

    for title, key in [
        ('Affected devices', 'affected'),
        ('Rerouted sensors', 'rerouted'),
        ('Blocked routes', 'blocked')
    ]:

        data.append(

            [title]+[
                str(len(app.stats[m][key]))
                for m in MODES
            ]
        )

    data.append(

        [f'{sensor} received / sent'] + [

            f"{r['received']} / {r['sent']}"

            for r in selected
        ]
    )

    data.append(

        [f'{sensor} PDR (%)'] + [

            f"{r['pdr']:.2f}"

            for r in selected
        ]
    )

    tab = fig.add_axes(
        [.06, .105, .88, .285]
    )

    tab.axis('off')

    table = tab.table(
        cellText=data,
        colLabels=['Metric', *MODES],
        cellLoc='center',
        bbox=[0, 0, 1, 1],
        colWidths=[.40, .20, .20, .20]
    )

    style_table(table, 10)

    fig.text(
        .06, .065,

        f"Defense improvement: "
        f"{rows[2]['pdr']-rows[1]['pdr']:+.2f} "
        f"percentage points",

        fontsize=13,
        weight='bold',
        color=BG
    )

    # CUSTOM CASE HISTORY

    if kind == 'Custom Case':

        active = [
            h for h in app.history
            if h['active']
        ]

        if active:

            avgs = [
                sum(h[m] for h in active)/len(active)
                for m in MODES
            ]

            fig.text(
                .06, .045,
                f"Run: {len(app.history)} batches, "
                f"{len(active)} ON | "
                f"Active-batch mean PDR: "
                f"N {avgs[0]:.1f}% / "
                f"J {avgs[1]:.1f}% / "
                f"D {avgs[2]:.1f}%",
                fontsize=8,
                color='#475569'
            )

    fig.text(
        .06, .03,

        'Table: latest batch only. '
        'Latency: delivered packets only. '
        'Animation is illustrative.',

        fontsize=8,
        color='#475569'
    )

    with PdfPages(path) as pdf:

        pdf.savefig(fig)


def style_table(table, size):

    table.auto_set_font_size(False)
    table.set_fontsize(size)

    for (i, j), cell in table.get_celld().items():

        cell.set_edgecolor('#dbe3ec')

        cell.set_facecolor(
            '#152238' if i == 0
            else '#f1f5f9' if i % 2
            else 'white'
        )

        cell.get_text().set_color(
            'white' if i == 0 else BG
        )

        if i == 0:

            cell.get_text().set_weight('bold')


# ==========================================
# APPLICATION
# ==========================================

class App:

    def __init__(self, root):

        self.root = root
        self.security_enabled = "--sentinel" in sys.argv
        self.security_monitor = None
        self.security_graph = None
        if self.security_enabled:
            root.protocol("WM_DELETE_WINDOW", self.close_security)

        root.title('WSN | Industrial Security Lab')

        root.geometry('1400x820')
        root.minsize(1000, 620)
        root.configure(bg=BG)

        try:

            root.state('zoomed')

        except tk.TclError:

            pass

        self.n = tk.IntVar(value=20)
        self.k = tk.IntVar(value=1)

        self.packet_input = tk.IntVar(value=1000)
        self.total_packets = 1000

        self.results = None

        self.targets = ('S13',)

        self.kind = tk.StringVar(
            value='Constant'
        )

        # CUSTOM CASE SETTINGS
        # Minimum ON, Maximum ON
        # Minimum OFF, Maximum OFF
        # Minimum loss, Maximum loss

        self.burst_config = (
            2, 6, 1, 4, 47, 100
        )

        self.burst_info = None

        self.history = []

        self.applied_loss = 0
        self.centers = ()

        self.target_text = tk.StringVar(
            value='S13'
        )

        self.sensor = tk.StringVar(
            value='S1'
        )

        self.radius, self.loss, self.delay = [
            tk.IntVar(value=v)
            for v in (12, 65, 120)
        ]

        self.packets = {}

        self.batch = 0
        self.running = False
        self.last_settings = None

        self.rng = random.Random(123)

        self.ui()

        root.update_idletasks()

        self.generate()
        self.frame()


    def close_security(self):
        if self.security_monitor is not None:
            self.security_monitor.finish()
        self.root.destroy()

    # INTERFACE HELPERS

    def label(
            self, parent, text='', size=10,
            color=TEXT, bg=PANEL):

        return tk.Label(
            parent,
            text=text,
            font=('Segoe UI', size),
            fg=color,
            bg=bg
        )


    def button(
            self, parent, text, command,
            side=None):

        b = tk.Button(
            parent,
            text=text,
            command=command,
            bg='#2452b5',
            fg=TEXT,
            relief='flat',
            pady=4
        )

        b.pack(
            side=side or 'top',
            fill='x',
            expand=bool(side),
            padx=1,
            pady=2
        )

        return b


    # ======================================
    # DASHBOARD
    # ======================================

    def ui(self):

        self.label(
            self.root,
            'WSN / INDUSTRIAL SECURITY LAB',
            19,
            bg=BG
        ).pack(anchor='w', padx=14)

        self.label(
            self.root,
            'Three scenarios | Same topology | Same packet batch',
            10, MUTED, BG
        ).pack(anchor='w', padx=14)

        body = tk.Frame(
            self.root, bg=BG
        )

        body.pack(
            fill='both',
            expand=True,
            padx=10,
            pady=8
        )

        # SCROLLABLE SIDEBAR

        shell = tk.Frame(body, bg=PANEL)

        shell.pack(
            side='left',
            fill='y'
        )

        sc = tk.Canvas(
            shell,
            bg=PANEL,
            width=205,
            highlightthickness=0
        )

        sb = ttk.Scrollbar(
            shell,
            orient='vertical',
            command=sc.yview
        )

        sc.configure(
            yscrollcommand=sb.set
        )

        sb.pack(side='right', fill='y')
        sc.pack(side='left', fill='y')

        side = tk.Frame(
            sc,
            bg=PANEL,
            padx=10,
            pady=8
        )

        item = sc.create_window(
            0, 0,
            window=side,
            anchor='nw'
        )

        side.bind(
            '<Configure>',
            lambda e: sc.configure(
                scrollregion=sc.bbox('all')
            )
        )

        sc.bind(
            '<Configure>',
            lambda e: sc.itemconfigure(
                item,
                width=e.width
            )
        )

        view = tk.Frame(body, bg=BG)

        view.pack(
            side='left',
            fill='both',
            expand=True,
            padx=6
        )

        # NETWORK SETTINGS

        for title, var, lo, hi in [

            ('Sensors', self.n, 10, 60),

            ('Gateways', self.k, 1, 5),

            ('Packets / batch',
             self.packet_input, 10, 100000)

        ]:

            self.label(
                side, title,
                color=MUTED
            ).pack(anchor='w')

            ttk.Spinbox(
                side,
                from_=lo,
                to=hi,
                textvariable=var,
                width=17
            ).pack(fill='x')

        self.button(
            side,
            'Apply network / packets',
            self.generate
        )

        # JAMMING SETTINGS

        self.label(
            side,
            'JAMMING SETTINGS',
            11, BLUE
        ).pack(anchor='w', pady=(6, 0))

        self.label(
            side,
            'Jamming type',
            color=MUTED
        ).pack(anchor='w')

        ttk.Combobox(
            side,
            textvariable=self.kind,
            values=JAMMING_TYPES,
            state='readonly',
            width=17
        ).pack(fill='x')

        self.custom_button = self.button(
            side,
            'Configure Custom Case',
            self.configure_timing
        )

        self.button(
            side,
            'Choose target nodes',
            self.choose_targets
        )

        tk.Label(
            side,
            textvariable=self.target_text,
            bg=PANEL,
            fg=TEXT,
            wraplength=170
        ).pack(fill='x')

        for title, var, lo, hi in [

            ('Radius (units)',
             self.radius, 1, 100),

            ('Link loss (other modes %)',
             self.loss, 0, 100),

            ('Extra latency (ms)',
             self.delay, 0, 500)

        ]:

            control = tk.Scale(
                side,
                label=title,
                variable=var,
                from_=lo,
                to=hi,
                orient='horizontal',
                length=170,
                bg=PANEL,
                fg=TEXT,
                troughcolor=LINE,
                highlightthickness=0
            )

            control.pack(fill='x')

            if var is self.loss:

                self.loss_control = control

        self.kind.trace_add(
            'write',
            self.update_mode_controls
        )

        self.update_mode_controls()

        # INSPECT SENSOR

        self.label(
            side,
            'Inspect sensor',
            color=MUTED
        ).pack(anchor='w')

        self.inspect = ttk.Combobox(
            side,
            textvariable=self.sensor,
            state='readonly',
            width=17
        )

        self.inspect.pack(fill='x')

        # START AND STOP

        actions = tk.Frame(
            side, bg=PANEL
        )

        actions.pack(fill='x')

        self.start_btn = self.button(
            actions,
            'Start',
            self.start,
            'left'
        )

        self.stop_btn = self.button(
            actions,
            'Stop',
            self.stop,
            'left'
        )

        # EXPORT BUTTONS

        actions = tk.Frame(
            side, bg=PANEL
        )

        actions.pack(fill='x')

        self.button(
            actions,
            'CSV export',
            self.export_csv,
            'left'
        )

        self.button(
            actions,
            'PDF export',
            self.export_pdf,
            'left'
        )

        # STATUS BAR

        bar = tk.Frame(view, bg=BG)

        bar.pack(fill='x')

        self.status = self.label(
            bar, '', 10, MUTED, BG
        )

        self.status.pack(
            side='left',
            fill='x',
            expand=True
        )

        self.button(
            bar,
            'Node details',
            self.show_details,
            'right'
        )

        if self.security_enabled:
            self.security_label = self.label(view, "SIEM operational stream: waiting for Start", 10, GREEN, BG)
            self.security_label.pack(anchor="w", pady=3)

        # LEGENDS

        self.label(
            view,

            'White dot: packet | Red X: dropped | '
            'Green ring: delivered | Purple ring: rerouted '
            '(illustrative animation)',

            9, MUTED, BG

        ).pack(
            side='bottom',
            fill='x'
        )

        legend = tk.Frame(
            view, bg=BG
        )

        legend.pack(
            side='bottom',
            fill='x'
        )

        for name, color in [

            ('Sensor', BLUE),

            ('Gateway', GOLD),

            ('Affected', RED),

            ('Rerouted', PURPLE),

            ('Healthy selected path', GREEN)

        ]:

            self.label(
                legend,
                '● '+name,
                9, color, BG
            ).pack(
                side='left',
                expand=True
            )

        # THREE SCENARIO PANELS

        panels = tk.Frame(
            view, bg=BG
        )

        panels.pack(
            fill='both',
            expand=True
        )

        panels.rowconfigure(
            0, weight=1
        )

        self.panels = {}

        for i, (mode, color) in enumerate(MODES.items()):

            panels.columnconfigure(
                i,
                weight=1,
                uniform='map'
            )

            p = tk.Frame(
                panels,
                bg=PANEL,
                highlightbackground=color,
                highlightthickness=1
            )

            p.grid(
                row=0,
                column=i,
                sticky='nsew',
                padx=3
            )

            self.label(
                p,
                mode.upper(),
                15,
                color
            ).pack(pady=(6, 0))

            self.label(
                p,

                [
                    'No interference',
                    'Original routes',
                    'Adaptive routes'
                ][i],

                9, MUTED

            ).pack()

            pdr = self.label(
                p, '', 23, color
            )

            pdr.pack()

            metrics = self.label(
                p, '', 10
            )

            metrics.pack()

            selected = self.label(
                p, '', 10, color
            )

            selected.pack(pady=3)

            route = self.label(
                p, '', 9, MUTED
            )

            route.pack(
                side='bottom',
                fill='x',
                pady=5
            )

            route.bind(

                '<Configure>',

                lambda e, r=route: r.configure(
                    wraplength=max(100, e.width-8)
                )
            )

            canvas = tk.Canvas(
                p,
                bg=PANEL,
                width=1,
                height=1,
                highlightthickness=0
            )

            canvas.pack(
                fill='both',
                expand=True
            )

            self.panels[mode] = (
                pdr,
                metrics,
                route,
                canvas,
                selected
            )


    # ======================================
    # MODE CONTROLS
    # ======================================

    def update_mode_controls(self, *_):

        custom = (
            self.kind.get() == 'Custom Case'
        )

        self.custom_button.config(

            state='normal'
            if custom else 'disabled'
        )

        self.loss_control.config(

            state='disabled'
            if custom else 'normal'
        )


    def settings(self):

        return (

            self.targets,

            self.radius.get(),

            0 if self.kind.get() == 'Custom Case'
            else self.loss.get(),

            self.delay.get(),

            self.kind.get(),

            self.burst_config
        )


    def timing_description(self):

        if self.kind.get() == 'Custom Case':

            a, b, c, d, lo, hi = self.burst_config

            def span(x, y):

                return (
                    str(x)
                    if x == y
                    else f'{x}-{y}'
                )

            return (
                f'ON {span(a,b)} / '
                f'OFF {span(c,d)} batches | '
                f'Loss {span(lo,hi)}%'
            )

        return ''


    def burst_status(self):

        if self.burst_info is None:

            return ''

        active, number, position, duration, loss = self.burst_info

        phase = (
            'Burst'
            if active
            else 'Recovery'
        )

        return (
            f'{phase} {number} | '
            f'{position}/{duration} batches'
        )


    # ======================================
    # CUSTOM CASE WINDOW
    # ======================================

    def configure_timing(self):

        if self.kind.get() != 'Custom Case':

            messagebox.showinfo(
                'Custom Case',
                'Select Custom Case first.'
            )

            return

        win = tk.Toplevel(self.root)

        win.title('Custom Case settings')

        win.transient(self.root)
        win.grab_set()

        labels = (

            'Minimum ON batches',

            'Maximum ON batches',

            'Minimum OFF batches',

            'Maximum OFF batches',

            'Minimum link loss (%)',

            'Maximum link loss (%)'
        )

        variables = [

            tk.StringVar(value=str(v))

            for v in self.burst_config
        ]

        for title, var in zip(labels, variables):

            ttk.Label(
                win,
                text=title
            ).pack(
                padx=20,
                pady=(8, 0)
            )

            ttk.Entry(
                win,
                textvariable=var
            ).pack(
                padx=20,
                pady=2
            )

        ttk.Label(
            win,

            text=(
                'Equal min/max = fixed value.\n'
                'Different values = random range.\n'
                'These loss limits replace the main slider.'
            ),

            justify='center'

        ).pack(
            padx=12,
            pady=8
        )

        def apply():

            try:

                values = tuple(
                    int(v.get())
                    for v in variables
                )

                random_burst(0, values)

                self.burst_config = values

            except ValueError:

                messagebox.showerror(

                    'Invalid input',

                    'Durations: 1-60 batches.\n'
                    'Loss: 0-100%.\n'
                    'Minimum must not exceed maximum.',

                    parent=win
                )

                return

            win.destroy()

        ttk.Button(
            win,
            text='Apply',
            command=apply
        ).pack(pady=12)


    # ======================================
    # MULTIPLE JAMMING TARGETS
    # ======================================

    def short_targets(self, targets):

        return ', '.join(targets[:4]) + (

            f' +{len(targets)-4} more'

            if len(targets)>4
            else ''
        )


    def center_text(self):

        if not self.centers:

            return 'No active interference'

        text = '; '.join(

            f'({x:g}, {y:g})'

            for x, y in self.centers[:3]
        )

        return 'Centers: '+text+(

            f' +{len(self.centers)-3} more'

            if len(self.centers)>3
            else ''
        )


    def target_label(self):

        self.target_text.set(
            self.short_targets(self.targets)
        )


    def choose_targets(self):

        win = tk.Toplevel(self.root)

        win.title('Choose jammer targets')
        win.geometry('300x420')

        win.transient(self.root)
        win.grab_set()

        ttk.Label(
            win,
            text='Click to select or deselect nodes'
        ).pack(pady=8)

        area = ttk.Frame(win)

        area.pack(
            fill='both',
            expand=True,
            padx=10
        )

        box = tk.Listbox(
            area,
            selectmode='multiple',
            exportselection=False
        )

        scroll = ttk.Scrollbar(
            area,
            command=box.yview
        )

        box.config(
            yscrollcommand=scroll.set
        )

        scroll.pack(
            side='right',
            fill='y'
        )

        box.pack(
            side='left',
            fill='both',
            expand=True
        )

        nodes = list(self.graph)

        for i, node in enumerate(nodes):

            box.insert('end', node)

            if node in self.targets:

                box.selection_set(i)

        def apply():

            selected = tuple(
                nodes[i]
                for i in box.curselection()
            )

            if not selected:

                messagebox.showwarning(

                    'Targets',

                    'Select at least one node.',

                    parent=win
                )

                return

            self.targets = selected

            self.target_label()

            win.destroy()

        ttk.Button(
            win,
            text='Apply targets',
            command=apply
        ).pack(pady=8)


    # ======================================
    # GENERATE NETWORK
    # ======================================

    def generate(self):

        try:

            n = self.n.get()

            k = self.k.get()

            packets = self.packet_input.get()

            if not n <= packets <= 100000:

                raise ValueError(
                    'Invalid packet count'
                )

            graph, positions = build_network(n, k)

        except (ValueError, tk.TclError):

            messagebox.showerror(

                'Invalid input',

                'Use 10-60 sensors, 1-5 gateways '
                'and packets between sensor count '
                'and 100000.'
            )

            return

        self.total_packets = packets

        self.stop()

        self.graph = graph

        self.positions = positions

        sensors = [

            s for s in graph

            if s.startswith('S')
        ]

        self.inspect['values'] = sensors

        if self.sensor.get() not in sensors:

            self.sensor.set(sensors[0])

        self.targets = tuple(

            t for t in self.targets

            if t in graph

        ) or (sensors[0],)

        self.target_label()

        self.last_settings = None

        self.render(preview=True)


    # ======================================
    # START AND STOP
    # ======================================

    def start(self):

        if self.running:

            return

        try:

            n = len(
                self.scenarios['Normal'][1]
            )

            k = len(self.graph)-n

            if (

                self.packet_input.get() != self.total_packets

                or self.n.get() != n

                or self.k.get() != k
            ):

                self.generate()

                n = len(
                    self.scenarios['Normal'][1]
                )

                k = len(self.graph)-n

                if (

                    self.packet_input.get() != self.total_packets

                    or self.n.get() != n

                    or self.k.get() != k
                ):

                    return

        except tk.TclError:

            messagebox.showerror(
                'Invalid input',
                'Enter valid whole numbers.'
            )

            return

        self.running = True

        self.start_btn.config(
            state='disabled'
        )

        self.stop_btn.config(
            state='normal'
        )

        self.last_frame = time.monotonic()

        self.render()

        self.next_batch = self.last_frame+1


    def stop(self):

        self.running = False

        self.start_btn.config(
            state='normal'
        )

        self.stop_btn.config(
            state='disabled'
        )

        self.status.config(

            text=(

                f'STOPPED | Batch {self.batch} | '

                f'{self.kind.get()} | '

                f'{"ON" if self.centers else "OFF"} | '

                + self.burst_status()
            )
        )


    # ======================================
    # SIMULATION LOOP
    # ======================================

    def frame(self):

        now = time.monotonic()

        if self.running:

            dt = min(
                now-self.last_frame,
                .1
            )

            self.last_frame = now

            if (

                now >= self.next_batch

                or self.settings() != self.last_settings
            ):

                self.render()

                self.next_batch = now+1

            elif self.sensor.get() != self.last_sensor:

                self.redraw()

            for mode in MODES:

                self.animate(mode, dt)

        elif self.settings() != self.last_settings:

            self.render(preview=True)

        elif self.sensor.get() != self.last_sensor:

            self.redraw()

        self.root.after(
            35,
            self.frame
        )


    # ======================================
    # PERFORMANCE CALCULATIONS
    # ======================================

    def render(self, preview=False):

        settings = self.settings()

        if settings != self.last_settings:

            self.packets.clear()
            self.history.clear()

            self.batch = 0

            self.last_settings = settings

        if not preview:

            self.batch += 1

        targets, radius, loss, delay, kind, burst_config = settings

        step = max(0, self.batch-1)

        previous_loss = self.applied_loss

        previous_centers = self.centers

        self.burst_info = None

        # CUSTOM CASE

        if kind == 'Custom Case':

            self.burst_info = random_burst(
                step,
                burst_config
            )

            active, _, _, _, self.applied_loss = self.burst_info

            self.centers = (

                tuple(
                    self.positions[t]
                    for t in targets
                )

                if active else ()
            )

        # CONSTANT AND MOBILE

        else:

            self.centers = jammer_centers(

                self.positions,

                targets,

                kind,

                step
            )

            self.applied_loss = (

                loss
                if self.centers
                else 0
            )

        # RESET ANIMATION WHEN CONDITIONS CHANGE

        if (

            previous_loss != self.applied_loss

            or previous_centers != self.centers
        ):

            for mode in ('Jamming', 'Defense'):

                self.packets.pop(mode, None)

        # CALCULATE THREE SCENARIOS

        self.scenarios, results = compare(

            self.graph,

            self.positions,

            targets,

            radius,

            self.applied_loss,

            delay,

            seed=25+self.batch,

            total_packets=self.total_packets,

            centers=self.centers
        )

        if self.security_enabled and not preview:
            from wsn_security import Monitor
            try:
                if self.security_graph is not self.graph or self.security_monitor is None:
                    if self.security_monitor is not None:
                        self.security_monitor.finish()
                    self.security_monitor = Monitor(self.graph, self.total_packets)
                    self.security_graph = self.graph
                actual_graph = self.scenarios['Jamming'][0]
                live = self.security_monitor.observe(actual_graph)
                self.security_label.config(text=(
                    f"SIEM operational stream | PDR {live['pdr']:.1f}% | "
                    f"{live['bad_link_count']} abnormal links | "
                    f"Rerouted {live['rerouted']} | {live['state']}"
                ))
            except Exception as exc:
                self.security_label.config(text=f"SIEM monitoring error: {exc}")

        original = self.scenarios['Normal'][1]

        self.stats = {

            m: node_stats(
                g, r, a, original
            )

            for m, (g, r, a)
            in self.scenarios.items()
        }

        self.results = (

            None
            if preview
            else results
        )

        # STORE PERFORMANCE HISTORY

        if not preview:

            self.history.append(dict(

                batch=self.batch,

                active=bool(self.centers),

                loss=self.applied_loss,

                phase=self.burst_status(),

                **{
                    m: results[m]['pdr']
                    for m in MODES
                }
            ))

        state = (

            'READY'
            if preview
            else 'RUNNING'
        )

        active_text = (

            'ON'
            if self.centers
            else 'OFF'
        )

        self.status.config(

            text=(

                f'{state} | Batch {self.batch} | '

                f'{kind}: {active_text} | '

                f'Loss {self.applied_loss}% | '

                + (
                    self.burst_status()

                    or self.timing_description()
                )
            )
        )

        # UPDATE METRICS

        for mode, r in results.items():

            pdr, metrics, _, _, _ = self.panels[mode]

            stats = self.stats[mode]

            pdr.config(

                text='-- Network PDR'

                if preview

                else f"{r['pdr']:.1f}% Network PDR"
            )

            text = (

                'Waiting for Start'

                if preview else (

                    f"Sent {r['sent']:,} | "

                    f"Received {r['received']:,} | "

                    f"Lost {r['lost']:,}\n"

                    f"Latency {latency(r['latency'])}"

                    f"{' ms' if r['latency'] is not None else ''}"
                )
            )

            text += (

                f"\nAffected {len(stats['affected'])} | "

                f"Rerouted {len(stats['rerouted'])} | "

                f"Blocked {len(stats['blocked'])}"
            )

            if (

                kind == 'Custom Case'

                and mode != 'Normal'
            ):

                text += (

                    f'\n{self.burst_status()} | '

                    f'Loss {self.applied_loss}%'
                )

            metrics.config(text=text)

        self.redraw()


    # ======================================
    # NETWORK VISUALIZATION
    # ======================================

    def redraw(self):

        sensor = self.sensor.get()

        if sensor != getattr(
                self, 'last_sensor', None):

            self.packets.clear()

        self.last_sensor = sensor

        self.points = {}

        original = self.scenarios['Normal'][1]

        for mode, (graph, routes, affected) in self.scenarios.items():

            _, _, route, c, selected = self.panels[mode]

            path = routes.get(sensor)

            # INDIVIDUAL SENSOR RESULTS

            if self.results is not None:

                d = self.results[mode]['per_sensor'][sensor]

                selected.config(

                    text=(

                        f"{sensor}: {d['pdr']:.1f}% PDR "

                        f"({d['received']}/{d['sent']})\n"

                        f"Expected: {d['expected_pdr']:.1f}%"
                    )
                )

            else:

                selected.config(

                    text=(

                        f"{sensor}: expected PDR "

                        f"{100*path_probability(graph,path):.1f}%"
                    )
                )

            route.config(

                text='Route: '+(

                    ' → '.join(path)

                    if path

                    else 'No reachable gateway'
                )
            )

            changed = {

                s for s, p in routes.items()

                if p and p != original[s]
            }

            c.delete('all')

            w = max(c.winfo_width(), 50)

            h = max(c.winfo_height(), 50)

            scale = max(

                .1,

                min(
                    (w-34)/100,
                    (h-34)/100
                )
            )

            xy = {

                n: (

                    w/2+(x-50)*scale,

                    h/2-(y-50)*scale
                )

                for n, (x, y)
                in self.positions.items()
            }

            self.points[mode] = xy

            # JAMMING ZONES

            if mode != 'Normal':

                for cx, cy in self.centers:

                    x = w/2+(cx-50)*scale

                    y = h/2-(cy-50)*scale

                    r = self.last_settings[1]*scale

                    c.create_oval(

                        x-r, y-r,

                        x+r, y+r,

                        fill='#38253b',

                        outline=RED,

                        dash=(4, 3)
                    )

            # WIRELESS LINKS

            for a, b in graph.edges:

                c.create_line(

                    *xy[a],

                    *xy[b],

                    fill=(

                        RED

                        if a in affected or b in affected

                        else LINE
                    )
                )

            # SELECTED ROUTE

            for a, b in zip(

                    path or [],

                    (path or [])[1:]):

                bad = (

                    a in affected

                    or b in affected
                )

                c.create_line(

                    *xy[a],

                    *xy[b],

                    fill=RED if bad else GREEN,

                    width=3,

                    dash=(4, 3) if bad else ()
                )

            # SENSORS AND GATEWAYS

            for node, (x, y) in xy.items():

                gw = node.startswith('Gateway')

                r = 12 if gw else (

                    8 if len(graph)>35
                    else 10
                )

                color = (

                    RED if node in affected

                    else GOLD if gw

                    else PURPLE if node in changed

                    else BLUE
                )

                # PURPLE REROUTING INDICATOR

                if node in changed:

                    c.create_oval(

                        x-r-4, y-r-4,

                        x+r+4, y+r+4,

                        outline=PURPLE,

                        width=2,

                        tags=('rerouted', node)
                    )

                c.create_oval(

                    x-r, y-r,

                    x+r, y+r,

                    fill=color,

                    outline=TEXT

                    if node == sensor else PANEL,

                    width=2
                )

                c.create_text(

                    x, y,

                    text=node.replace(
                        'Gateway', 'GW'
                    ),

                    fill=BG,

                    font=('Segoe UI', 7, 'bold')
                )

            if (

                mode in self.packets

                and self.packets[mode]['path'] != path
            ):

                del self.packets[mode]


    # ======================================
    # PACKET ANIMATION
    # ======================================

    def animate(self, mode, dt):

        graph, routes, _ = self.scenarios[mode]

        path = routes.get(
            self.last_sensor
        )

        c = self.panels[mode][3]

        c.delete('packet')

        if not path or len(path)<2:

            return

        if mode not in self.packets:

            self.packets[mode] = dict(

                path=path,

                hop=0,

                elapsed=0,

                phase='travel',

                drop=(

                    self.rng.random()

                    < graph[path[0]][path[1]]['loss']
                )
            )

        s = self.packets[mode]

        s['elapsed'] += dt

        a, b = path[s['hop']:s['hop']+2]

        ax, ay = self.points[mode][a]

        bx, by = self.points[mode][b]

        duration = .22+min(

            graph[a][b]['latency'], 500

        )/700

        # MOVING PACKET

        if s['phase'] == 'travel':

            end = .65 if s['drop'] else 1

            p = min(
                s['elapsed']/duration,
                end
            )

            x = ax+(bx-ax)*p

            y = ay+(by-ay)*p

            c.create_oval(

                x-4, y-4,

                x+4, y+4,

                fill='white',

                outline=BLUE,

                tags='packet'
            )

            if p >= end:

                if s['drop']:

                    s.update(
                        phase='lost',
                        elapsed=0
                    )

                elif s['hop'] == len(path)-2:

                    s.update(
                        phase='delivered',
                        elapsed=0
                    )

                else:

                    s['hop'] += 1

                    s['elapsed'] = 0

                    a, b = path[
                        s['hop']:s['hop']+2
                    ]

                    s['drop'] = (

                        self.rng.random()

                        < graph[a][b]['loss']
                    )

        # LOST PACKET

        elif s['phase'] == 'lost':

            x = ax+(bx-ax)*.65

            y = ay+(by-ay)*.65

            c.create_line(

                x-6, y-6,

                x+6, y+6,

                fill=RED,

                width=3,

                tags='packet'
            )

            c.create_line(

                x-6, y+6,

                x+6, y-6,

                fill=RED,

                width=3,

                tags='packet'
            )

            if s['elapsed'] >= .35:

                del self.packets[mode]

        # SUCCESSFUL DELIVERY

        else:

            c.create_oval(

                bx-17, by-17,

                bx+17, by+17,

                outline=GREEN,

                width=3,

                tags='packet'
            )

            if s['elapsed'] >= .35:

                del self.packets[mode]


    # ======================================
    # NODE DETAILS
    # ======================================

    def show_details(self):

        win = tk.Toplevel(self.root)

        win.title(
            'Actual node and route details'
        )

        win.geometry('900x500')

        box = tk.Text(

            win,

            wrap='word',

            font=('Consolas', 10)
        )

        box.pack(
            fill='both',
            expand=True
        )

        for mode, stats in self.stats.items():

            box.insert(
                'end',
                mode.upper()+'\n'
            )

            for title, key in [

                ('Affected devices', 'affected'),

                ('Rerouted sensors', 'rerouted'),

                ('Blocked assigned routes', 'blocked')

            ]:

                nodes = stats[key]

                box.insert(

                    'end',

                    f"{title} ({len(nodes)}): "

                    f"{', '.join(nodes) or 'None'}\n"
                )

            box.insert('end', '\n')

            for sensor, path in self.scenarios[mode][1].items():

                text = (

                    ' -> '.join(path)

                    if path

                    else 'No route'
                )

                if self.results is not None:

                    d = self.results[mode]['per_sensor'][sensor]

                    text += (

                        f" | {d['received']}/{d['sent']} "

                        f"received ({d['pdr']:.1f}%)"
                    )

                box.insert(

                    'end',

                    f'{sensor}: {text}\n'
                )

            box.insert('end', '\n')

        box.config(
            state='disabled'
        )


    # ======================================
    # CSV EXPORT
    # ======================================

    def export_csv(self):

        if (

            self.results is None

            or self.settings() != self.last_settings
        ):

            messagebox.showinfo(

                'No results',

                'Press Start with the current settings first.'
            )

            return

        self.stop()

        tag = stamp()

        rows = []

        targets, radius, loss, delay, kind, burst_config = self.last_settings

        attack = dict(

            jamming_type=kind,

            jammer_active=bool(self.centers),

            centers=str(self.centers),

            configured_loss=(

                loss
                if kind != 'Custom Case'
                else ''
            ),

            applied_loss=self.applied_loss,

            custom_case_config=(

                str(burst_config)

                if kind == 'Custom Case'

                else ''
            ),

            burst_phase=self.burst_status()
        )

        for mode, r in self.results.items():

            for sensor, d in r['per_sensor'].items():

                path = self.scenarios[mode][1][sensor]

                rows.append(dict(

                    **attack,

                    batch=self.batch,

                    mode=mode,

                    sensor=sensor,

                    targets=', '.join(targets),

                    radius=radius,

                    intensity=self.applied_loss,

                    extra_latency=delay,

                    total_packets=self.total_packets,

                    route=' -> '.join(path or []),

                    **d
                ))

        save_csv(

            OUT/f'packet_details_{tag}.csv',

            rows
        )

        summary = []

        for mode, r in self.results.items():

            summary.append(dict(

                **attack,

                batch=self.batch,

                mode=mode,

                targets=', '.join(targets),

                radius=radius,

                intensity=self.applied_loss,

                extra_latency=delay,

                **{

                    k: v

                    for k, v in r.items()

                    if k != 'per_sensor'
                },

                **{

                    k: len(v)

                    for k, v in self.stats[mode].items()
                }
            ))

        save_csv(

            OUT/f'network_summary_{tag}.csv',

            summary
        )

        if self.history:

            save_csv(

                OUT/f'batch_history_{tag}.csv',

                self.history
            )

        messagebox.showinfo(

            'CSV saved',

            str(OUT)
        )


    # ======================================
    # PDF EXPORT
    # ======================================

    def export_pdf(self):

        if (

            self.results is None

            or self.settings() != self.last_settings
        ):

            messagebox.showinfo(

                'No results',

                'Press Start with the current settings first.'
            )

            return

        self.stop()

        path = OUT/f'live_ratios_{stamp()}.pdf'

        try:

            write_pdf(path, self)

        except Exception as exc:

            messagebox.showerror(

                'PDF error',

                str(exc)
            )

            return

        messagebox.showinfo(

            'PDF saved',

            str(path)
        )


# ==========================================
# START APPLICATION
# ==========================================

if __name__ == '__main__':

    root = tk.Tk()

    App(root)

    root.mainloop()
