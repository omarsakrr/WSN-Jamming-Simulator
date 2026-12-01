
import math
import random
import networkx as nx


JAMMING_TYPES = (
    'Constant',
    'Custom Case',
    'Mobile'
)


# DIJKSTRA ROUTING
def get_routes(graph, defense=False):

    gateways = [
        n for n in graph
        if n.startswith('Gateway')
    ]

    routing = graph.copy()

    if defense:

        routing.remove_edges_from([
            (a, b)
            for a, b, d in routing.edges(data=True)
            if d['loss'] >= 1
        ])

    def weight(a, b, d):

        return d['latency'] + (
            200 * d['loss'] if defense else 0
        )

    _, paths = nx.multi_source_dijkstra(
        routing, gateways, weight=weight
    )

    return {
        s: paths[s][::-1] if s in paths else None
        for s in graph if s.startswith('S')
    }


# CUSTOM JAMMING CASE
def random_burst(step, config):

    min_on, max_on, min_off, max_off, min_loss, max_loss = config

    if not (
        step >= 0
        and 1 <= min_on <= max_on <= 60
        and 1 <= min_off <= max_off <= 60
        and 0 <= min_loss <= max_loss <= 100
    ):

        raise ValueError('Invalid custom settings.')

    rng = random.Random(2026)

    burst = 0

    while True:

        burst += 1

        on = rng.randint(min_on, max_on)
        off = rng.randint(min_off, max_off)
        loss = rng.randint(min_loss, max_loss)

        if step < on:

            return True, burst, step+1, on, loss

        step -= on

        if step < off:

            return False, burst, step+1, off, 0

        step -= off


# JAMMER LOCATIONS
def jammer_centers(
        positions, targets,
        kind='Constant', step=0,
        config=(2, 6, 1, 4, 47, 100)):

    targets = (
        (targets,)
        if isinstance(targets, str)
        else tuple(targets)
    )

    if not targets or any(
        t not in positions for t in targets
    ):

        raise ValueError('Select valid jammer targets.')

    if kind not in JAMMING_TYPES or step < 0:

        raise ValueError('Invalid jamming type.')

    centers = tuple(
        positions[t] for t in targets
    )

    if kind == 'Custom Case':

        if not random_burst(step, config)[0]:

            return ()

    if kind == 'Mobile':

        return tuple(
            (
                100 - abs(
                    (x + 6*step) % 200 - 100
                ),
                y
            )
            for x, y in centers
        )

    return centers


# APPLY INTERFERENCE
def jam_network(
        graph, positions, target,
        radius, intensity, delay,
        centers=None):

    if centers is None:

        centers = jammer_centers(
            positions, target
        )

    affected = {

        n for n, p in positions.items()

        if any(
            math.dist(p, c) <= radius
            for c in centers
        )
    }

    jammed = graph.copy()

    for a, b, d in jammed.edges(data=True):

        if a in affected or b in affected:

            d['loss'] = max(
                d['loss'], intensity / 100
            )

            d['latency'] += delay

    return jammed, affected


# ROUTE DELIVERY PROBABILITY
def path_probability(graph, path):

    if not path:

        return 0.0

    return math.prod(
        1 - graph[a][b]['loss']
        for a, b in zip(path, path[1:])
    )


# PACKET TRANSMISSION
def transmit(
        graph, routes, seed,
        total_packets=1000):

    if not len(routes) <= total_packets <= 100000:

        raise ValueError(
            'Invalid packet count.'
        )

    rng = random.Random(seed)

    each, remainder = divmod(
        total_packets, len(routes)
    )

    details = {}

    for i, (sensor, path) in enumerate(routes.items()):

        sent = each + (i < remainder)

        probability = path_probability(
            graph, path
        )

        received = sum(
            rng.random() < probability
            for _ in range(sent)
        )

        delay = sum(
            graph[a][b]['latency']
            for a, b in zip(path, path[1:])
        ) if path else 0

        details[sensor] = dict(
            sent=sent,
            received=received,
            lost=sent-received,
            pdr=100*received/sent,
            expected_pdr=100*probability,
            latency=delay if received else None
        )

    received = sum(
        d['received']
        for d in details.values()
    )

    total_delay = sum(
        (d['latency'] or 0)*d['received']
        for d in details.values()
    )

    return dict(
        sent=total_packets,
        received=received,
        lost=total_packets-received,
        pdr=100*received/total_packets,

        latency=(
            total_delay/received
            if received else None
        ),

        per_sensor=details
    )


# COMPARE THE THREE SCENARIOS
def compare(
        graph, positions, target,
        radius, intensity, delay,
        seed, total_packets=1000,
        centers=None):

    normal = get_routes(graph)

    jammed, affected = jam_network(
        graph,
        positions,
        target,
        radius,
        intensity,
        delay,
        centers
    )

    defended = (
        get_routes(jammed, defense=True)
        if affected else normal
    )

    scenarios = {

        'Normal': (
            graph, normal, set()
        ),

        'Jamming': (
            jammed, normal, affected
        ),

        'Defense': (
            jammed, defended, affected
        )
    }

    results = {

        name: transmit(
            g, routes, seed, total_packets
        )

        for name, (g, routes, _) in scenarios.items()
    }

    return scenarios, results
