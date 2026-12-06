"""Observation-driven wireless monitoring for Sentinel OT (software simulation)."""
import json
import math
import random
import uuid
from contextlib import closing
from datetime import datetime, timezone

import siem_server as siem
from simulation import get_routes, transmit

PROBES_PER_LINK = 40
CALIBRATION_BATCHES = 5
PERSISTENCE = 2
RECOVERY_BATCHES = 2


def probe(graph, seed, count=PROBES_PER_LINK):
    """Only this measurement adapter reads simulated physical link attributes."""
    rng = random.Random(seed)
    readings = {}
    for a, b, data in graph.edges(data=True):
        received = sum(rng.random() >= data['loss'] for _ in range(count))
        # The original model has deterministic per-link latency for successful packets.
        readings[tuple(sorted((a, b)))] = {
            'sent': count, 'received': received,
            'latency': data['latency'] if received else None,
        }
    return readings


def estimated_graph(topology, readings, baseline):
    """Construct routing attributes from observations, not configured interference."""
    g = topology.copy()
    for a, b in g.edges:
        key = tuple(sorted((a, b)))
        r = readings[key]
        g[a][b]['loss'] = 1 - r['received'] / r['sent']
        g[a][b]['latency'] = (
            r['latency'] if r['latency'] is not None else baseline[key]['latency']
        )
    return g


def anomalies(readings, baseline):
    bad = []
    for key, r in readings.items():
        base = baseline[key]
        drop = base['pdr'] - 100 * r['received'] / r['sent']
        slow = r['latency'] is not None and r['latency'] > 2 * base['latency']
        if drop >= 20 or slow:
            bad.append(key)
    return bad


class Monitor:
    """One operational stream, independent of the original three comparison panels."""
    def __init__(self, clean_graph, packets):
        siem.initialize()
        self.topology = clean_graph.copy()
        self.packets = packets
        self.run_id = str(uuid.uuid4())
        self.batch = 0
        self.bad_streak = 0
        self.good_streak = 0
        self.active = False
        self.incident = None
        self.evidence = []
        self.previous_telemetry = None
        self.last_observation = None
        self.routes = get_routes(clean_graph)
        # Known-clean reference calibration, before observing interference.
        samples = [probe(clean_graph, 3000+i) for i in range(CALIBRATION_BATCHES)]
        self.baseline = {}
        for key in samples[0]:
            rows = [s[key] for s in samples]
            delays = [r['latency'] for r in rows if r['latency'] is not None]
            self.baseline[key] = {
                'pdr': 100 * sum(r['received'] for r in rows) / sum(r['sent'] for r in rows),
                'latency': sum(delays)/len(delays) if delays else 1.0,
            }
        normal = [transmit(clean_graph, self.routes, 4000+i, packets) for i in range(CALIBRATION_BATCHES)]
        self.base_pdr = sum(r['pdr'] for r in normal)/len(normal)
        delays = [r['latency'] for r in normal if r['latency'] is not None]
        self.base_latency = sum(delays)/len(delays) if delays else None
        self.emit('WSN_BASELINE', 'info', 'Five clean reference batches calibrated', {
            'baseline_pdr': self.base_pdr, 'baseline_latency': self.base_latency,
            'calibration_probe_packets': CALIBRATION_BATCHES * PROBES_PER_LINK * len(self.baseline),
        })

    def emit(self, kind, severity, description, meta=None):
        return siem.ingest({
            'event_id': str(uuid.uuid4()), 'source': 'wsn', 'asset_id': 'WSN-01',
            'event_type': kind, 'severity': severity, 'description': description,
            'metadata': {'run_id': self.run_id, 'batch': self.batch, **(meta or {})},
        })['event_id']

    def save_incident(self, status):
        if not self.incident:
            return
        with closing(siem.connect()) as db, db:
            db.execute('''INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET status=excluded.status, evidence=excluded.evidence''',
                (self.incident, 'R5', 'Suspected wireless communication disruption', 'WSN-01', '',
                 'high', status, datetime.now(timezone.utc).isoformat(), json.dumps(self.evidence)))

    def finish(self):
        if self.incident:
            self.evidence.append(self.emit('WSN_MONITOR_STOPPED', 'warning', 'Monitoring ended before interference clearance'))
            self.save_incident('MONITORING_ENDED')
            self.incident = None

    def observe(self, actual_graph):
        self.batch += 1
        seed = 5000 + self.batch
        readings = probe(actual_graph, seed)
        estimated = estimated_graph(self.topology, readings, self.baseline)
        bad = anomalies(readings, self.baseline)
        # Detection uses link observations and two consecutive abnormal batches.
        self.bad_streak = self.bad_streak + 1 if bad else 0
        detected = self.bad_streak >= PERSISTENCE
        detected_now = detected and not self.active
        if detected_now:
            self.active = True
            self.good_streak = 0
            self.incident = str(uuid.uuid4())
            self.evidence = ([self.previous_telemetry] if self.previous_telemetry else []) + [self.emit('WSN_ANOMALY', 'high', 'Persistent abnormal link measurements', {
                'bad_links': bad, 'consecutive_batches': self.bad_streak,
            })]
            self.save_incident('OPEN')
            self.evidence.append(self.emit('WSN_RESPONSE', 'info', 'SIEM enabled measurement-based Dijkstra routing'))
            self.save_incident('RESPONDING')
        normal_routes = get_routes(self.topology)
        operational_routes = get_routes(estimated, defense=True) if self.active else normal_routes
        result = transmit(actual_graph, operational_routes, seed+10000, self.packets)
        reference = transmit(actual_graph, normal_routes, seed+10000, self.packets)
        rerouted = sum(bool(p) and p != normal_routes[s] for s, p in operational_routes.items())
        no_path = sum(p is None for p in operational_routes.values())
        healthy = result['pdr'] >= self.base_pdr - 5 and result['latency'] is not None and (
            self.base_latency is None or result['latency'] <= 2*self.base_latency)
        self.good_streak = self.good_streak+1 if healthy else 0
        state = 'NORMAL' if not bad else 'OBSERVING'
        # Every S1 application packet in a batch carries that batch's virtual reading.
        delivered = result['per_sensor']['S1']['received'] > 0
        reading = round(65 + 4 * math.sin(self.batch / 8), 2) if delivered else None
        meta = {'sensor_id': 'S1', 'temperature': reading, 'reading_delivered': delivered,
                'pdr': result['pdr'], 'latency': result['latency'], 'sent': result['sent'],
                'received': result['received'], 'lost': result['lost'], 'unprotected_pdr': reference['pdr'],
                'baseline_pdr': self.base_pdr, 'baseline_latency': self.base_latency,
                'bad_links': bad, 'bad_link_count': len(bad), 'probe_packets': PROBES_PER_LINK * len(readings),
                'rerouted': rerouted, 'no_path': no_path, 'defense_active': self.active}
        if self.active:
            if self.good_streak >= RECOVERY_BATCHES:
                state = 'MITIGATED' if bad else 'RESOLVED'
            elif result['pdr'] > reference['pdr'] + 1:
                state = 'PARTIAL'
            else:
                state = 'DEGRADED'
            # Recovery must be measured; not assumed after a routing command.
            if state != getattr(self, 'last_state', None):
                self.evidence.append(self.emit('WSN_RECOVERY_STATUS', 'info' if state in ('MITIGATED','RESOLVED') else 'warning', state, meta))
                self.save_incident(state)
            if state == 'RESOLVED':
                self.active = False
                self.incident = None
                self.bad_streak = 0
        self.last_state = state
        meta['state'] = state
        eid = self.emit('WSN_TELEMETRY', 'warning' if bad else 'info',
                        f"PDR {result['pdr']:.1f}% | {len(bad)} abnormal links | {state}", meta)
        self.previous_telemetry = eid
        self.last_observation = {
            'run_id': self.run_id,
            'batch': self.batch,
            'state': state,
            'defense_active': self.active,
            'incident_id': self.incident,
            'bad_streak': self.bad_streak,
            'good_streak': self.good_streak,
            'readings': {k: dict(v) for k, v in readings.items()},
            'bad_links': list(bad),
            'normal_routes': {s: (list(p) if p else None) for s, p in normal_routes.items()},
            'operational_routes': {s: (list(p) if p else None) for s, p in operational_routes.items()},
            'per_sensor': {s: dict(d) for s, d in result['per_sensor'].items()},
            'unprotected_per_sensor': {s: dict(d) for s, d in reference['per_sensor'].items()},
            'unprotected_latency': reference['latency'],
        }
        if self.incident and detected_now:
            self.evidence.append(eid)
            self.save_incident(state)
        return meta
