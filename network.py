
"""Create a connected industrial wireless mesh network."""

import random
import math
from itertools import combinations
import networkx as nx


def build_network(sensor_count=20, gateway_count=1):

    if not 10 <= sensor_count <= 60 or not 1 <= gateway_count <= 5:
        raise ValueError('Choose 10-60 sensors and 1-5 gateways.')

    rng = random.Random(42)

    sites = [
        (50, 50),
        (20, 20),
        (80, 80),
        (20, 80),
        (80, 20)
    ]

    # Generate until the network is connected
    for attempt in range(1000):

        positions = {}

        # Create gateways
        for i in range(gateway_count):
            name = 'Gateway' if i == 0 else f'Gateway{i+1}'
            positions[name] = sites[i]

        # Create sensors
        for i in range(1, sensor_count + 1):
            positions[f'S{i}'] = (
                rng.randint(0, 100),
                rng.randint(0, 100)
            )

        # Create network graph
        graph = nx.Graph()
        graph.add_nodes_from(positions)

        # Connect nodes within communication range
        for a, b in combinations(positions, 2):

            distance = math.dist(positions[a], positions[b])

            if distance <= 40:
                graph.add_edge(
                    a,
                    b,
                    latency=5 + 0.2 * distance,
                    loss=0.01
                )

        # Accept only a fully connected network
        if nx.is_connected(graph):
            return graph, positions

    raise ValueError('Could not generate a connected network.')
