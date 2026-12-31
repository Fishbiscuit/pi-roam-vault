"""Offline trial for a NetworkX wheel source copy with Python 3.11+."""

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


class DepthTests(unittest.TestCase):
    def setUp(self):
        self.g = nx.DiGraph([(0,1),(1,2),(2,3),(3,1),(2,4),(4,4)])

    def test_descendants(self):
        self.assertEqual(nx.descendants(self.g, 0, depth_limit=2), {1,2})

    def test_ancestors(self):
        self.assertEqual(nx.ancestors(self.g, 4, depth_limit=2), {1,2})

    def test_zero(self):
        for f in (nx.ancestors, nx.descendants):
            self.assertEqual(f(self.g, 2, depth_limit=0), set())

    def test_missing(self):
        for f in (nx.ancestors, nx.descendants):
            with self.assertRaises(nx.NetworkXError):
                f(self.g, 99, depth_limit=0)

    def test_validation(self):
        for f in (nx.ancestors, nx.descendants):
            for bad in (True,False,0.5,"2",[]):
                with self.assertRaises(TypeError):
                    f(self.g, 1, depth_limit=bad)
            with self.assertRaises(ValueError):
                f(self.g, 1, depth_limit=-1)
            with self.assertRaises(TypeError):
                f(self.g, 1, 2)

    def test_legacy(self):
        self.assertEqual(nx.ancestors(self.g, 2), {0,1,3})
        self.assertEqual(nx.descendants(self.g, 2), {1,3,4})
        for f in (nx.ancestors, nx.descendants):
            self.assertEqual(f(self.g, 2), f(self.g, 2, depth_limit=None))

    def test_documentation(self):
        for f in (nx.ancestors, nx.descendants):
            self.assertIn("depth_limit", f.__doc__)
            self.assertIn("depth_limit", f.__doc__.split("Examples")[-1])

    def test_graph_families(self):
        rng = random.Random(9817)
        for kind in (nx.Graph,nx.DiGraph,nx.MultiGraph,nx.MultiDiGraph):
            g=kind()
            g.add_nodes_from(range(13))
            g.add_edges_from((rng.randrange(12),rng.randrange(12)) for _ in range(24))
            for start in g:
                for f, graph in ((nx.descendants,g),(nx.ancestors,g.reverse() if g.is_directed() else g)):
                    lengths=nx.single_source_shortest_path_length(graph,start)
                    for n in range(5):
                        self.assertEqual(f(g,start,depth_limit=n), {v for v,d in lengths.items() if 0<d<=n})

def main():
    run_upstream()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DepthTests)
    result = unittest.TestResult()
    suite.run(result)
    passed = result.testsRun - len(result.failures) - len(result.errors)
    print(f"New depth cases: {passed}/{result.testsRun} passed", flush=True)
    for test, error in result.errors + result.failures:
        print(f"{test.id().split('.')[-1]}: {error.strip().splitlines()[-1]}", flush=True)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
