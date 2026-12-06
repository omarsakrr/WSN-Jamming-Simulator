"""Headless background WSN monitoring engine for Sentinel OT.

Reuses the existing network topology, jamming simulation, weighted Dijkstra
routing, and observation-driven SIEM monitor without launching the standalone
Tkinter visualization window in main.py.
"""

import threading
import time

from network import build_network
from simulation import JAMMING_TYPES, jam_network, jammer_centers, random_burst
from wsn_security import Monitor


DEFAULT_BURST_CONFIG = (2, 6, 1, 4, 47, 100)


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

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False, "WSN monitoring is already running."

            self._stop_event.clear()
            self._phase = "STARTING"
            self._error = None
            self._jamming_active = False
            self._jamming_step = 0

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
                return False, "WSN monitoring is not running."
            self._stop_event.set()

        thread.join(timeout=timeout)

        with self._lock:
            still_alive = thread.is_alive()
            if not still_alive:
                self._thread = None
                self._jamming_active = False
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

    def _build_observed_graph(self, clean_graph, positions):
        with self._lock:
            if not self._jamming_active:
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
                return clean_graph
            centers = tuple(positions[t] for t in targets)
            jammed, _ = jam_network(
                clean_graph, positions, targets, radius, applied_loss, delay, centers=centers
            )
            return jammed

        centers = jammer_centers(positions, targets, kind=kind, step=step)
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

            with self._lock:
                self._phase = "CALIBRATING"

            # Performs the existing 5 clean reference calibration batches
            monitor = Monitor(clean_graph, self.packets)
            if self._stop_event.is_set():
                return

            with self._lock:
                self._phase = "MONITORING"

            while not self._stop_event.is_set():
                actual_graph = self._build_observed_graph(clean_graph, positions)
                meta = monitor.observe(actual_graph)
                with self._lock:
                    self._last_telemetry = meta
                    self._last_telemetry_at = time.time()

                # Interruptible sleep so stop() completes immediately
                if self._stop_event.wait(self.batch_interval):
                    break

        except Exception as exc:
            with self._lock:
                self._error = str(exc)
                self._phase = "ERROR"
                self._jamming_active = False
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
                if self._phase != "ERROR":
                    self._phase = "STANDBY"
