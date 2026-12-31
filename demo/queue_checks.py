"""Measure work at the depth boundary of the reviewed NetworkX traversal."""
from collections import deque
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd()))
import networkx as nx
from networkx.algorithms import dag

counts = {"graph_families": 0, "depth_zero_checks": 0, "depth_limit_checks": 0, "deque_items_inserted": 0}
terminal_nodes = set()
forbid_queue = False

class ObservedQueue(deque):
    def __init__(self, items=(), maxlen=None):
        assert not forbid_queue, "A zero-depth search created a work queue"
        items = list(items)
        for item in items:
            self.observe(item)
        super().__init__(items, maxlen)

    @staticmethod
    def observe(item):
        fields = item if isinstance(item, tuple) else (item,)
        assert not any(isinstance(value, str) and value in terminal_nodes for value in fields), \
            "A terminal-depth node entered the work queue"
        counts["deque_items_inserted"] += 1

    def append(self, item):
        self.observe(item)
        super().append(item)

    def appendleft(self, item):
        self.observe(item)
        super().appendleft(item)

    def extend(self, iterable):
        items = list(iterable)
        for item in items:
            self.observe(item)
        super().extend(items)

    def extendleft(self, iterable):
        items = list(iterable)
        for item in items:
            self.observe(item)
        super().extendleft(items)

# Instrument the original queue's operations when that traversal representation is
# still used. A correct algorithm can also avoid the deque representation entirely.
dag.deque = ObservedQueue
for kind in (nx.Graph, nx.DiGraph, nx.MultiGraph, nx.MultiDiGraph):
    graph = kind([("west", "near west"), ("near west", "origin"), ("origin", "near east"),
                  ("near east", "east"), ("origin", "near east"), ("near east", "near east")])
    counts["graph_families"] += 1
    for search, orientation in ((nx.descendants, graph), (nx.ancestors, graph.reverse() if graph.is_directed() else graph)):
        forbid_queue = True
        assert search(graph, "origin", depth_limit=0) == set()
        counts["depth_zero_checks"] += 1
        forbid_queue = False
        distances = nx.single_source_shortest_path_length(orientation, "origin")
        terminal_nodes = {node for node, distance in distances.items() if distance == 2}
        assert terminal_nodes
        assert search(graph, "origin", depth_limit=2) == {
            node for node, distance in distances.items() if 0 < distance <= 2
        }
        counts["depth_limit_checks"] += 1
        terminal_nodes = set()
print(json.dumps(counts))
