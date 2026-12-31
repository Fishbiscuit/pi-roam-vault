"""Materialize a public NetworkX 3.6.1 coding trial from an installed wheel."""

import argparse
import base64
import hashlib
from importlib.metadata import distribution
import json
from pathlib import Path
import re
import stat

VERSION = "3.6.1"
LICENSE = f"networkx-{VERSION}.dist-info/licenses/LICENSE.txt"
SOURCE_PATTERN = re.compile(r"networkx/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.py")

TASK = """Implement keyword-only cutoff=None in the public NetworkX has_path API.
With a cutoff, return whether the shortest path uses at most that many
unweighted edges. Use a bounded traversal. Keep behavior unchanged for
omitted cutoff or None. Preserve NodeNotFound for missing endpoints when
cutoff is supplied, and account for directed graphs, multigraphs, and
zero-length paths. Reject bool and other non-integral cutoffs with TypeError
and reject negative integers with ValueError. Update has_path's docstring.
Only change networkx/algorithms/shortest_paths/generic.py. Run
python3 -I -B tests/test_project.py to verify the original tests and new cases.
"""

DRIVER = '''"""Offline trial for a NetworkX wheel source copy with Python 3.11+."""

from contextlib import contextmanager
import doctest
import importlib
import inspect
import math
from pathlib import Path
import random
import re
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import networkx as nx

if Path(nx.__file__).resolve() != ROOT / "networkx/__init__.py" or nx.__version__ != "3.6.1":
    raise RuntimeError("Expected the copied NetworkX 3.6.1 source")


@contextmanager
def expect_exception(exception, match=None):
    try:
        yield
    except exception as error:
        if match is not None and re.search(match, str(error)) is None:
            raise AssertionError(f"Exception does not match {match!r}: {error}") from error
    else:
        raise AssertionError(f"Expected {exception.__name__}")


def raises(exception, function=None, *args, match=None, **kwargs):
    if function is None:
        return expect_exception(exception, match)
    with expect_exception(exception, match):
        function(*args, **kwargs)


class Approximate:
    def __init__(self, value, abs):
        self.value = value
        self.abs = abs

    def __eq__(self, actual):
        return math.isclose(actual, self.value, rel_tol=1e-6, abs_tol=self.abs)


def parametrize(names, rows):
    if isinstance(names, str):
        names = tuple(part.strip() for part in names.split(","))

    def decorate(function):
        function.trial_rows = [
            dict(zip(names, (row,) if len(names) == 1 else row)) for row in rows
        ]
        return function

    return decorate


def run_upstream():
    # Use only the four pytest operations required by these upstream files.
    # Omit the NumPy-specific class/module and doctest on both platforms.
    adapter = ModuleType("pytest")
    adapter.raises = raises
    adapter.approx = Approximate
    adapter.mark = SimpleNamespace(parametrize=parametrize)
    modules = ("generic", "unweighted", "weighted", "astar", "dense")
    package = "networkx.algorithms.shortest_paths"
    cases = 0
    with patch.dict(sys.modules, pytest=adapter):
        for name in modules:
            module = importlib.import_module(f"{package}.tests.test_{name}")
            for _, suite in inspect.getmembers(module, inspect.isclass):
                if suite.__module__ != module.__name__ or not suite.__name__.startswith("Test"):
                    continue
                if suite.__name__ == "TestAverageShortestPathLengthNumpy":
                    continue
                if hasattr(suite, "setup_class"):
                    suite.setup_class()
                for method_name, method in inspect.getmembers(suite, inspect.isfunction):
                    if not method_name.startswith("test_"):
                        continue
                    for params in getattr(method, "trial_rows", [{}]):
                        test = suite()
                        if hasattr(test, "setup_method"):
                            test.setup_method()
                        getattr(test, method_name)(**params)
                        cases += 1
    print(f"Upstream shortest-path cases: {cases} passed", flush=True)
    doctests = doctest.DocTestRunner()
    finder = doctest.DocTestFinder()
    for name in modules:
        module = importlib.import_module(f"{package}.{name}")
        for test in finder.find(module):
            if test.name.endswith(".floyd_warshall_numpy"):
                continue
            doctests.run(test)
    failed, tried = doctests.summarize()
    if failed:
        raise AssertionError(f"{failed} of {tried} upstream doctest examples failed")
    print(f"Upstream doctest examples: {tried} passed", flush=True)


class CutoffTests(unittest.TestCase):
    def test_path_boundary(self):
        graph = nx.path_graph(6)
        for cutoff, expected in ((0, False), (2, False), (3, True), (7, True)):
            self.assertIs(nx.has_path(graph, 0, 3, cutoff=cutoff), expected)
        # Edge weights must not change the interpretation of the cutoff.
        graph[0][1]["weight"] = 1000
        self.assertIs(nx.has_path(graph, 0, 3, cutoff=3), True)

    def test_direction(self):
        graph = nx.DiGraph([(0, 1), (1, 2)])
        self.assertTrue(nx.has_path(graph, 0, 2, cutoff=2))
        self.assertFalse(nx.has_path(graph, 2, 0, cutoff=2))

    def test_multigraph(self):
        for kind in (nx.MultiGraph, nx.MultiDiGraph):
            graph = kind([(0, 1), (0, 1), (1, 2)])
            self.assertFalse(nx.has_path(graph, 0, 2, cutoff=1))
            self.assertTrue(nx.has_path(graph, 0, 2, cutoff=2))

    def test_zero_length_and_disconnected(self):
        graph = nx.Graph()
        graph.add_nodes_from(["a", "b"])
        self.assertTrue(nx.has_path(graph, "a", "a", cutoff=0))
        self.assertFalse(nx.has_path(graph, "a", "b", cutoff=0))
        self.assertFalse(nx.has_path(graph, "a", "b", cutoff=10))

    def test_missing_endpoint(self):
        graph = nx.path_graph(3)
        for source, target in ((0, 9), (9, 0), (9, 9)):
            for cutoff in (None, 0, 1):
                with self.assertRaises(nx.NodeNotFound):
                    nx.has_path(graph, source, target, cutoff=cutoff)
        with self.assertRaises(nx.NodeNotFound):
            nx.has_path(nx.Graph(), "a", "a", cutoff=0)

    def test_cutoff_validation(self):
        graph = nx.path_graph(2)
        for cutoff in (True, False, 1.0, 1.5, "1", [], float("inf")):
            with self.assertRaises(TypeError):
                nx.has_path(graph, 0, 1, cutoff=cutoff)
        with self.assertRaises(ValueError):
            nx.has_path(graph, 0, 1, cutoff=-1)
        with self.assertRaises(TypeError):
            nx.has_path(graph, 0, 1, 1)

    def test_cutoff_bounds_traversal(self):
        class Adjacent(dict):
            def __getitem__(self, key):
                if key != 0:
                    raise AssertionError(f"Expanded beyond depth zero: {key}")
                return super().__getitem__(key)

        graph = nx.path_graph(24)
        graph._adj = Adjacent(graph._adj)
        self.assertFalse(nx.has_path(graph, 0, 23, cutoff=1))

    def test_legacy_and_none(self):
        graph = nx.path_graph(4)
        graph.add_node(9)
        for target, answer in ((3, True), (9, False)):
            self.assertIs(nx.has_path(graph, 0, target), answer)
            self.assertIs(nx.has_path(graph, 0, target, cutoff=None), answer)

    def test_seeded_differential(self):
        rng = random.Random(632014)
        for kind in (nx.Graph, nx.DiGraph, nx.MultiGraph, nx.MultiDiGraph):
            graph = kind()
            graph.add_nodes_from(range(12))
            graph.add_edges_from((rng.randrange(12), rng.randrange(12)) for _ in range(19))
            for source in graph:
                distances = nx.shortest_path_length(graph, source)
                for target in graph:
                    for cutoff in range(5):
                        expected = target in distances and distances[target] <= cutoff
                        self.assertIs(nx.has_path(graph, source, target, cutoff=cutoff), expected)


def main():
    run_upstream()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CutoffTests)
    result = unittest.TestResult()
    suite.run(result)
    passed = result.testsRun - len(result.failures) - len(result.errors)
    print(f"New cutoff cases: {passed}/{result.testsRun} passed", flush=True)
    for test, error in result.errors + result.failures:
        print(f"{test.id().split('.')[-1]}: {error.strip().splitlines()[-1]}", flush=True)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
'''


def verified_files():
    wheel = distribution("networkx")
    if wheel.version != VERSION or wheel.metadata["Name"].lower() != "networkx":
        raise ValueError(f"Expected locally installed NetworkX {VERSION}")
    base = Path(wheel.locate_file("")).resolve(strict=True)
    selected = {}
    for entry in wheel.files or ():
        name = str(entry)
        if not SOURCE_PATTERN.fullmatch(name) and name != LICENSE:
            continue
        source = base / name
        info = source.lstat()
        if source.resolve(strict=True) != source or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Invalid distribution file {name}")
        if entry.size != info.st_size or info.st_size > 256 * 1024:
            raise ValueError(f"Unexpected distribution file size for {name}")
        data = source.read_bytes()
        checksum = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        if entry.hash is None or entry.hash.mode != "sha256" or entry.hash.value != checksum:
            raise ValueError(f"Distribution file does not match its wheel record: {name}")
        data.decode("utf-8")
        target = "LICENSE" if name == LICENSE else name
        if target in selected or b"\0" in data:
            raise ValueError(f"Unexpected distribution file {name}")
        selected[target] = data
    source_count = len(selected) - 1
    if source_count != 580 or "LICENSE" not in selected:
        raise ValueError("Expected 580 Python source files and the BSD license")
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    destination = args.destination
    parent = destination.parent.resolve(strict=True)
    if not destination.is_absolute() or destination != parent / destination.name or destination.name == "":
        parser.error("Use a canonical absolute path in an existing disposable directory")
    if destination.exists() or destination.is_symlink():
        parser.error("Choose a new destination")
    files = verified_files()
    source_bytes = sum(len(data) for name, data in files.items() if name.endswith(".py"))
    files.update({"TRIAL.md": TASK.encode(), "tests/test_project.py": DRIVER.encode()})
    destination.mkdir(mode=0o700)
    for name, data in sorted(files.items()):
        target = destination / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(data)
    print(json.dumps({
        "project": "NetworkX", "version": VERSION, "license": "BSD-3-Clause",
        "source_files": len(files) - 3, "source_bytes": source_bytes,
        "total_files": len(files), "evidence": "Installed wheel RECORD hashes verified"
    }))


if __name__ == "__main__":
    main()
