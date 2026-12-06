"""Headless background WSN monitoring engine for Sentinel OT.

Reuses the existing network topology, jamming simulation, weighted Dijkstra
routing, and observation-driven SIEM monitor without launching the standalone
Tkinter visualization window in main.py.

Exposes a thread-safe, read-only visualization snapshot interface
(visualizer_snapshot()) so an attached UI visualizer reflects the single
running simulation without duplicating Monitor instances or SIEM events.
"""

import threading
import time

from network import build_network
from simulation import JAMMING_TYPES, get_routes, jam_network, jammer_centers, random_burst
from wsn_security import PERSISTENCE, RECOVERY_BATCHES, Monitor


DEFAULT_BURST_CONFIG = (2, 6, 1, 4, 47, 100)
MAX_HISTORY_BATCHES = 120


class WSNBackgroundWorker:
    """Thread-safe headless controller for background WSN SIEM monitoring."""

    def __init__(self, sensor_count=20, gateway_count=1, packets=1000,
                 batch_interval=1.2):
        self.sensor_count = sensor_count
        self.gateway_count = gateway_count
        self.packets = packets
        self.batch_interval = batch_interval

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = None

        self._phase = "STANDBY"
        self._error = None
        self._jamming_active = False
        self._jamming_step = 0
        self._jamming_config = {
            "targets": ("S13",),
            "radius": 12,
            "intensity": 100,
            "delay": 120,
            "kind": "Constant",
            "burst_config": DEFAULT_BURST_CONFIG,
        }
        self._last_telemetry = None
        self._last_telemetry_at = None

        # Read-only visualization state (all reads/writes protected by _lock)
        self._topology_nodes = []
        self._topology_positions = {}
        self._topology_edges = []
        self._normal_routes = {}
        self._run_id = None
        self._batch = 0
        self._baseline_links = {}
        self._observed_links = {}
        self._bad_links = []
        self._failed_links = []
        self._previous_routes = {}
        self._operational_routes = {}
        self._per_sensor = {}
        self._unprotected_per_sensor = {}
        self._unprotected_latency = None
        self._recovery = None
        self._jammer_centers = ()
        self._history = []

    def _ensure_preview_topology_locked(self):
        """Populate topology coordinates lazily for STANDBY display (no SIEM events)."""
        if self._topology_positions:
            return
        try:
            g, pos = build_network(self.sensor_count, self.gateway_count)
        except Exception:
            return
        self._topology_nodes = sorted(
            g.nodes(),
            key=lambda n: (0 if n.startswith("Gateway") else 1, int(n[1:]) if n.startswith("S") and n[1:].isdigit() else 0, n),
        )
        self._topology_positions = {n: (float(xy[0]), float(xy[1])) for n, xy in pos.items()}
        self._topology_edges = sorted(tuple(sorted((a, b))) for a, b in g.edges())
        routes = get_routes(g)
        self._normal_routes = {s: (list(p) if p else None) for s, p in routes.items()}

    def is_running(self):
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def is_jamming(self):
        with self._lock:
            return self._jamming_active

    def status_snapshot(self):
        with self._lock:
            running = self._thread is not None and self._thread.is_alive()
            phase = self._phase
            # Detect unexpected thread exit if phase wasn't reset cleanly
            if not running and phase in ("STARTING", "CALIBRATING", "MONITORING"):
                phase = "ERROR" if self._error else "STANDBY"
            return {
                "running": running,
                "phase": phase,
                "error": self._error,
                "jamming_active": self._jamming_active,
                "jamming_kind": self._jamming_config["kind"],
                "last_telemetry": dict(self._last_telemetry) if self._last_telemetry else None,
                "last_telemetry_at": self._last_telemetry_at,
            }

    def visualizer_snapshot(self):
        """Return a thread-safe, detached copy of the worker's live state for UI rendering."""
        with self._lock:
            self._ensure_preview_topology_locked()
            running = self._thread is not None and self._thread.is_alive()
            phase = self._phase
            if not running and phase in ("STARTING", "CALIBRATING", "MONITORING"):
                phase = "ERROR" if self._error else "STANDBY"

            telemetry = dict(self._last_telemetry) if self._last_telemetry else None
            if telemetry and "bad_links" in telemetry:
                telemetry["bad_links"] = [tuple(e) for e in telemetry["bad_links"]]

            if phase == "ERROR":
                mon_state = "ERROR"
            elif phase in ("STANDBY", "STARTING", "CALIBRATING"):
                mon_state = phase
            elif telemetry is not None:
                raw_state = telemetry.get("state", "NORMAL")
                mon_state = "MONITORING" if raw_state == "NORMAL" else raw_state
            else:
                mon_state = "MONITORING"

            now = time.time()
            has_telemetry = telemetry is not None and self._last_telemetry_at is not None
            is_stale = (
                has_telemetry
                and (not running or phase != "MONITORING" or (now - self._last_telemetry_at) >= 4.0)
            )

            normal_routes = {
                s: (list(p) if p else None) for s, p in self._normal_routes.items()
            }
            op_routes = {
                s: (list(p) if p else None) for s, p in self._operational_routes.items()
            }
            prev_routes = {
                s: (list(p) if p else None) for s, p in self._previous_routes.items()
            }

            active_map = op_routes if op_routes else normal_routes
            rerouted_sensors = sorted(
                (
                    s for s, p in op_routes.items()
                    if p and normal_routes.get(s) and p != normal_routes[s]
                ),
                key=lambda s: int(s[1:]) if s.startswith("S") and s[1:].isdigit() else 0,
            )
            no_path_sensors = sorted(
                (s for s, p in op_routes.items() if p is None),
                key=lambda s: int(s[1:]) if s.startswith("S") and s[1:].isdigit() else 0,
            )
            gateway_assignments = {
                s: (p[-1] if p else None) for s, p in active_map.items()
            }

            return {
                "running": running,
                "phase": phase,
                "monitoring_state": mon_state,
                "is_stale": is_stale,
                "error": self._error,
                "run_id": self._run_id,
                "batch": self._batch,
                "updated_at": self._last_telemetry_at,
                "jamming_active": self._jamming_active,
                "jamming_config": {
                    **self._jamming_config,
                    "targets": tuple(self._jamming_config["targets"]),
                    "burst_config": tuple(self._jamming_config["burst_config"]),
                },
                "jammer_centers": tuple(self._jammer_centers),
                "nodes": list(self._topology_nodes),
                "positions": dict(self._topology_positions),
                "edges": list(self._topology_edges),
                "baseline_links": {k: dict(v) for k, v in self._baseline_links.items()},
                "observed_links": {k: dict(v) for k, v in self._observed_links.items()},
                "bad_links": list(self._bad_links),
                "failed_links": list(self._failed_links),
                "normal_routes": normal_routes,
                "previous_routes": prev_routes,
                "operational_routes": op_routes,
                "rerouted_sensors": rerouted_sensors,
                "no_path_sensors": no_path_sensors,
                "gateway_assignments": gateway_assignments,
                "per_sensor": {s: dict(d) for s, d in self._per_sensor.items()},
                "unprotected_per_sensor": {s: dict(d) for s, d in self._unprotected_per_sensor.items()},
                "telemetry": telemetry,
                "unprotected_latency": self._unprotected_latency,
                "recovery": dict(self._recovery) if self._recovery else None,
                "history": [dict(h) for h in self._history],
            }

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False, "WSN monitoring is already running."

            self._stop_event.clear()
            self._phase = "STARTING"
            self._error = None
            self._jamming_active = False
            self._jamming_step = 0
            self._jammer_centers = ()

            self._thread = threading.Thread(
                target=self._run,
                name="SentinelWSNWorker",
                daemon=True,
            )
            self._thread.start()
        return True, "WSN background monitoring started (calibrating baseline)."

    def stop(self, timeout=5.0):
        with self._lock:
            thread = self._thread
            if thread is None or not thread.is_alive():
                self._phase = "STANDBY"
                self._jamming_active = False
                self._jammer_centers = ()
                return False, "WSN monitoring is not running."
            self._stop_event.set()

        thread.join(timeout=timeout)

        with self._lock:
            still_alive = thread.is_alive()
            if not still_alive:
                self._thread = None
                self._jamming_active = False
                self._jammer_centers = ()
                if self._phase != "ERROR":
                    self._phase = "STANDBY"
        if still_alive:
            return False, "WSN worker did not terminate within timeout."
        return True, "WSN monitoring stopped cleanly."

    def set_jamming(self, enabled, targets=None, radius=None, intensity=None,
                    delay=None, kind=None, burst_config=None):
        with self._lock:
            if kind is not None:
                if kind not in JAMMING_TYPES:
                    raise ValueError(f"Unsupported jamming type: {kind}")
                self._jamming_config["kind"] = kind
            if targets is not None:
                self._jamming_config["targets"] = (
                    (targets,) if isinstance(targets, str) else tuple(targets)
                )
            if radius is not None:
                self._jamming_config["radius"] = radius
            if intensity is not None:
                self._jamming_config["intensity"] = intensity
            if delay is not None:
                self._jamming_config["delay"] = delay
            if burst_config is not None:
                self._jamming_config["burst_config"] = tuple(burst_config)

            self._jamming_active = bool(enabled)
            if self._jamming_active:
                self._jamming_step = 0
            else:
                self._jammer_centers = ()

    def _build_observed_graph(self, clean_graph, positions):
        with self._lock:
            if not self._jamming_active:
                self._jammer_centers = ()
                return clean_graph
            cfg = dict(self._jamming_config)
            step = self._jamming_step
            self._jamming_step += 1

        kind = cfg["kind"]
        targets = cfg["targets"]
        radius = cfg["radius"]
        delay = cfg["delay"]

        if kind == "Custom Case":
            active, _, _, _, applied_loss = random_burst(step, cfg["burst_config"])
            if not active:
                with self._lock:
                    self._jammer_centers = ()
                return clean_graph
            centers = tuple(positions[t] for t in targets)
            with self._lock:
                self._jammer_centers = centers
            jammed, _ = jam_network(
                clean_graph, positions, targets, radius, applied_loss, delay, centers=centers
            )
            return jammed

        centers = jammer_centers(positions, targets, kind=kind, step=step)
        with self._lock:
            self._jammer_centers = centers
        if not centers:
            return clean_graph
        jammed, _ = jam_network(
            clean_graph, positions, targets, radius, cfg["intensity"], delay, centers=centers
        )
        return jammed

    def _run(self):
        monitor = None
        try:
            clean_graph, positions = build_network(
                self.sensor_count, self.gateway_count
            )
            if self._stop_event.is_set():
                return

            nodes_sorted = sorted(
                clean_graph.nodes(),
                key=lambda n: (0 if n.startswith("Gateway") else 1, int(n[1:]) if n.startswith("S") and n[1:].isdigit() else 0, n),
            )
            pos_copy = {n: (float(xy[0]), float(xy[1])) for n, xy in positions.items()}
            edges_sorted = sorted(tuple(sorted((a, b))) for a, b in clean_graph.edges())
            clean_routes = {s: (list(p) if p else None) for s, p in get_routes(clean_graph).items()}

            with self._lock:
                self._topology_nodes = nodes_sorted
                self._topology_positions = pos_copy
                self._topology_edges = edges_sorted
                self._normal_routes = clean_routes
                self._previous_routes = {}
                self._operational_routes = {}
                self._observed_links = {}
                self._bad_links = []
                self._failed_links = []
                self._per_sensor = {}
                self._unprotected_per_sensor = {}
                self._history = []
                self._batch = 0
                self._recovery = None
                self._phase = "CALIBRATING"

            # Performs the existing 5 clean reference calibration batches
            monitor = Monitor(clean_graph, self.packets)
            if self._stop_event.is_set():
                return

            with self._lock:
                self._run_id = monitor.run_id
                self._baseline_links = {k: dict(v) for k, v in monitor.baseline.items()}
                self._phase = "MONITORING"

            while not self._stop_event.is_set():
                actual_graph = self._build_observed_graph(clean_graph, positions)
                meta = monitor.observe(actual_graph)
                obs = monitor.last_observation or {}
                now = time.time()

                observed_links = {}
                failed_links = []
                for key, r in obs.get("readings", {}).items():
                    sent = r["sent"]
                    recv = r["received"]
                    pdr_val = 100.0 * recv / sent if sent else 0.0
                    loss_val = 1.0 - (recv / sent) if sent else 1.0
                    observed_links[key] = {
                        "sent": sent,
                        "received": recv,
                        "pdr": pdr_val,
                        "loss": loss_val,
                        "latency": r["latency"],
                    }
                    if recv == 0:
                        failed_links.append(key)

                bad_links = [tuple(e) for e in obs.get("bad_links", [])]
                op_routes = obs.get("operational_routes", {})
                norm_routes = obs.get("normal_routes", clean_routes)
                sent_total = meta.get("sent", 0)
                loss_pct = (100.0 * meta.get("lost", 0) / sent_total) if sent_total else 0.0

                hist_point = {
                    "batch": obs.get("batch", monitor.batch),
                    "timestamp": now,
                    "pdr": meta["pdr"],
                    "unprotected_pdr": meta["unprotected_pdr"],
                    "loss_pct": loss_pct,
                    "latency": meta["latency"],
                    "unprotected_latency": obs.get("unprotected_latency"),
                    "bad_links": len(bad_links),
                    "rerouted": meta["rerouted"],
                    "no_path": meta["no_path"],
                    "state": meta["state"],
                }

                recovery_info = {
                    "defense_active": bool(obs.get("defense_active", False)),
                    "incident_id": obs.get("incident_id"),
                    "bad_streak": obs.get("bad_streak", 0),
                    "good_streak": obs.get("good_streak", 0),
                    "persistence_required": PERSISTENCE,
                    "recovery_required": RECOVERY_BATCHES,
                    "pdr_improved": meta["pdr"] > meta["unprotected_pdr"] + 1.0,
                    "abnormal_remain": len(bad_links) > 0,
                    "state": meta["state"],
                }

                with self._lock:
                    self._last_telemetry = meta
                    self._last_telemetry_at = now
                    self._run_id = obs.get("run_id", monitor.run_id)
                    self._batch = obs.get("batch", monitor.batch)
                    self._observed_links = observed_links
                    self._bad_links = bad_links
                    self._failed_links = sorted(failed_links)
                    if self._operational_routes:
                        self._previous_routes = {
                            s: (list(p) if p else None)
                            for s, p in self._operational_routes.items()
                        }
                    else:
                        self._previous_routes = {
                            s: (list(p) if p else None) for s, p in norm_routes.items()
                        }
                    self._normal_routes = {
                        s: (list(p) if p else None) for s, p in norm_routes.items()
                    }
                    self._operational_routes = {
                        s: (list(p) if p else None) for s, p in op_routes.items()
                    }
                    self._per_sensor = obs.get("per_sensor", {})
                    self._unprotected_per_sensor = obs.get("unprotected_per_sensor", {})
                    self._unprotected_latency = obs.get("unprotected_latency")
                    self._recovery = recovery_info
                    self._history.append(hist_point)
                    if len(self._history) > MAX_HISTORY_BATCHES:
                        self._history = self._history[-MAX_HISTORY_BATCHES:]

                # Interruptible sleep so stop() completes immediately
                if self._stop_event.wait(self.batch_interval):
                    break

        except Exception as exc:
            with self._lock:
                self._error = str(exc)
                self._phase = "ERROR"
                self._jamming_active = False
                self._jammer_centers = ()
        finally:
            if monitor is not None:
                try:
                    monitor.finish()
                except Exception as finish_exc:
                    with self._lock:
                        self._error = self._error or str(finish_exc)
                        self._phase = "ERROR"
            with self._lock:
                self._jamming_active = False
                self._jammer_centers = ()
                if self._phase != "ERROR":
                    self._phase = "STANDBY"
