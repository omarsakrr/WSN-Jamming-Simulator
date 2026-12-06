
import networkx as nx
import matplotlib.pyplot as plt
import math
import csv
from pathlib import Path

from network import G, positions
from baseline import normal_routes, simulate_communication

# Jamming configuration
JAMMER_POSITION = (71, 25)
JAMMING_RADIUS = 12
JAMMED_PACKET_LOSS = 0.65
ADDITIONAL_LATENCY = 120

# Copy the original network
jammed_graph = G.copy()

affected_nodes = []
affected_edges = []

# Identify nodes inside the jamming area
for node, position in positions.items():

    distance = math.dist(
        position, JAMMER_POSITION
    )

    if distance <= JAMMING_RADIUS:
        affected_nodes.append(node)

# Disrupt links connected to affected nodes
for a, b, data in jammed_graph.edges(data=True):

    if a in affected_nodes or b in affected_nodes:

        data["packet_loss"] = JAMMED_PACKET_LOSS
        data["latency"] += ADDITIONAL_LATENCY

        affected_edges.append((a, b))

# Continue using the original routing table
attack_results = simulate_communication(
    jammed_graph,
    normal_routes
)

if __name__ == "__main__":

    print("\n" + "=" * 45)
    print("WIRELESS JAMMING ATTACK")
    print("=" * 45)

    print("Jammer position:", JAMMER_POSITION)
    print("Jamming radius:", JAMMING_RADIUS)
    print("Affected nodes:", affected_nodes)
    print("Affected links:", len(affected_edges))

    print("\nNETWORK PERFORMANCE UNDER ATTACK")
    print("-" * 45)

    print("Packets sent:", attack_results["sent"])
    print("Packets received:", attack_results["received"])
    print("Packets lost:", attack_results["lost"])

    print(f'Packet delivery ratio: {attack_results["pdr"]:.2f}%')
    print(f'Packet loss rate: {attack_results["loss_rate"]:.2f}%')
    print(f'Average latency: {attack_results["avg_latency"]:.2f} ms')

    # Save attack metrics
    Path("results").mkdir(exist_ok=True)

    with open(
        "results/04_attack_metrics.csv",
        "w",
        newline=""
    ) as file:

        writer = csv.writer(file)
        writer.writerow(["Metric", "Value"])

        for key, value in attack_results.items():
            writer.writerow([key, value])

    # Visualize the jamming attack
    fig, ax = plt.subplots(figsize=(12, 9))

    jammed_zone = plt.Circle(
        JAMMER_POSITION,
        JAMMING_RADIUS,
        color="red",
        alpha=0.18
    )

    ax.add_patch(jammed_zone)

    node_colors = [
        "orange" if node == "Gateway"
        else "red" if node in affected_nodes
        else "skyblue"
        for node in jammed_graph.nodes
    ]

    edge_colors = [
        "red" if a in affected_nodes
        or b in affected_nodes
        else "gray"
        for a, b in jammed_graph.edges
    ]

    nx.draw_networkx(
        jammed_graph,
        pos=positions,
        node_color=node_colors,
        edge_color=edge_colors,
        node_size=700,
        font_size=9,
        font_weight="bold",
        ax=ax
    )

    ax.set_title(
        "Wireless Sensor Network Under Jamming Attack",
        fontsize=16
    )

    ax.set_aspect("equal")
    plt.tight_layout()

    plt.savefig(
        "results/05_jamming_attack.png",
        dpi=200
    )

    plt.show()
