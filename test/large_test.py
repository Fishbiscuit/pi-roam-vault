"""Capacity and path guard tests. These fixtures run on the host without a VM."""

import io
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))
import tree


def guest_program():
    scope = dict(vars(tree))
    for name in ("tasks.py", "guest.py"):
        source = (BACKEND / name).read_text()
        if name == "guest.py":
            source = source.removesuffix("main()\n")
        exec(compile(source, name, "exec"), scope)
    return scope


class LargeProject(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.guest = guest_program()

    def setUp(self):
        temporary = TemporaryDirectory(prefix="roam-tree-limit-")
        self.addCleanup(temporary.cleanup)
        self.scratch = Path(temporary.name).resolve()
        self.project = self.scratch / "project"

    def close_to_limit(self):
        # These characters occupy six bytes when JSON escapes them directly.
        # With base64, even this particular project stays in the sandbox envelope.
        block = "\x01" * tree.MAX_FILE
        prefix = ("a" * 96 + "/") * 5
        return {
            prefix + f"project-fixture-{i:04d}.py": block if i < 16 else ""
            for i in range(tree.MAX_FILES)
        }

    def test_maximum_flat_file_count_and_one_extra(self):
        files = {f"example-{i:04d}.txt": "" for i in range(tree.MAX_FILES)}
        tree.materialize(self.project, files)
        self.assertEqual(tree.scan(self.project), files)
        (self.project / "extra.txt").write_text("")
        with self.assertRaises(ValueError):
            tree.scan(self.project, source=True)

    def test_binary_encoding_round_trips_file_and_project_byte_limits(self):
        files = self.close_to_limit()
        packed = tree.pack_tree(files)
        wire = self.guest["bounded_job_json"]({
            "files": packed, "session": {"turn": 2, "history": "\x01" * (1024 * 1024)}
        })
        self.assertLess(len(wire), self.guest["JOB_WIRE_LIMIT"])
        self.assertEqual(tree.unpack_tree(json.loads(wire)["files"]), files)
        larger = dict(files)
        larger[next(reversed(larger))] = "x"
        with self.assertRaises(ValueError):
            tree.pack_tree(larger)
        packed[next(reversed(larger))] = "eA=="
        with self.assertRaises(ValueError):
            tree.unpack_tree(packed)

    def test_byte_counts_use_utf8_through_real_disk_io(self):
        text = "é" * (tree.MAX_FILE // 2)
        files = {f"nested/{i:02d}/data.txt": text for i in range(16)}
        tree.materialize(self.project, files)
        self.assertEqual(tree.scan(self.project), files)
        (self.project / "extra.txt").write_text("x")
        with self.assertRaises(ValueError):
            tree.scan(self.project)
        (self.project / "extra.txt").unlink()
        first = self.project / "nested/00/data.txt"
        first.write_text(text + "x")
        with self.assertRaises(ValueError):
            tree.scan(self.project)

    def test_extended_relative_paths_and_nested_put(self):
        exact = "a" * 96 + "/" + ("b" * 96 + "/") * 4 + "x" * (tree.MAX_PATH - 485)
        deep = ("a/" * (tree.MAX_DEPTH - 1)) + "data.txt"
        tree.materialize(self.project, {exact: "long", deep: "nested"})
        tree.put(self.project, deep, tree.digest(b"nested"), "updated")
        self.assertEqual(tree.scan(self.project), {exact: "long", deep: "updated"})
        for bad in (exact + "x", "z/" + deep, "../" + deep, "/" + deep, deep + ".pem",
                    deep.replace("/", "\\", 1), "nested/.git/hooks/run", "nested/id_rsa"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tree.valid(bad)

    def test_long_paths_do_not_open_hidden_files_or_linked_targets(self):
        self.project.mkdir()
        (self.project / "visible.txt").write_text("allowed")
        (self.project / ".git").mkdir()
        (self.project / ".git" / "not-copied").write_text("fixed private fixture")
        (self.project / ".env").write_text("fixed private fixture")
        self.assertEqual(tree.scan(self.project, source=True), {"visible.txt": "allowed"})
        outside = self.scratch / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("outside")
        (self.project / "linked-dir").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            tree.scan(self.project, source=True)
        with self.assertRaises(OSError):
            tree.put(self.project, "linked-dir/secret.txt", tree.digest(b"outside"), "new")
        with self.assertRaises(ValueError):
            tree.materialize(self.project / "linked-dir" / "unexpected", {"new.txt": "new"})
        self.assertEqual((outside / "secret.txt").read_text(), "outside")
        self.assertEqual(list(outside.iterdir()), [outside / "secret.txt"])

    def test_adoption_creates_deep_paths_and_rolls_back_a_partial_failure(self):
        original = {"z-existing.txt": "unchanged"}
        new_file = ("a/" * (tree.MAX_DEPTH - 1)) + "deep.txt"
        changed = {new_file: "new", "z-existing.txt": "updated"}
        candidate = "vault-change-" + "a" * 32
        tree.materialize(self.project, original)
        tree.materialize(self.scratch / candidate, changed)
        consent = {
            "expected": tree.manifest(original),
            "task": {"after": tree.manifest(changed), "candidate": candidate,
                     "delta": tree.digest(self.guest["diff_text"](original, changed).encode())},
        }

        def temporary_paths(name):
            return {"/tmp": self.scratch, "/workspace": self.project}.get(name, Path(name))

        def failure(base, name, old, text):
            if name == "z-existing.txt":
                raise RuntimeError("fixture write failure")
            return tree.put(base, name, old, text)

        files = dict(original)
        with patch.dict(self.guest, {"Path": temporary_paths, "put": failure}):
            with self.assertRaisesRegex(RuntimeError, "fixture write failure"):
                self.guest["adopt"](consent, files)
        self.assertEqual(tree.scan(self.project), original)
        self.assertFalse((self.project / "a").exists())
        with patch.dict(self.guest, {"Path": temporary_paths}):
            self.assertEqual(self.guest["adopt"](consent, files), {"changed": True})
        self.assertEqual(tree.scan(self.project), changed)

    def test_wire_refuses_path_collisions_and_non_text(self):
        for malformed in (
            {"dir/a.py": "YQ==", "Dir/b.py": "Yg=="},
            {"dir": "", "dir/b.py": "Yg=="},
            {"x": "/w=="}, {"x": "AA=="}, {"x": "%"},
            {"x": "$"}, {"x": "0" * (tree.MAX_B64_FILE + 1)},
        ):
            with self.subTest(paths=list(malformed)), self.assertRaises(ValueError):
                tree.unpack_tree(malformed)

    def test_guest_request_budget_allows_two_full_manifests(self):
        files = self.close_to_limit()
        manifest = {name: "a" * 64 for name in files}
        request = dict(expected=manifest, op="adopt", task=dict(after=manifest, delta="b" * 64))
        data = json.dumps(request).encode()
        self.assertGreater(len(data), 400000)
        self.assertEqual(self.guest["read_guest_request"](io.BytesIO(data)), request)
        too_long = b"{" + b" " * tree.GUEST_WIRE_LIMIT + b"}"
        with self.assertRaises(ValueError):
            self.guest["read_guest_request"](io.BytesIO(too_long))
        with self.assertRaises(ValueError):
            self.guest["read_guest_request"](io.BytesIO(data + b"{}"))

    def test_larger_tree_still_requires_small_reviewable_changes(self):
        large = "0123456789\n" * (tree.MAX_FILE // 11)
        self.assertIn("+added", self.guest["diff_text"]({"a": large}, {"a": large + "added\n"}))
        with self.assertRaises(ValueError):
            self.guest["diff_text"]({"a": "start\n"}, {"a": large})

    def test_embedded_sandbox_compiles_with_coordinated_limits(self):
        script = self.guest["sandbox_script"]()
        compile(script, "sandbox", "exec")
        compile(self.guest["BOOTSTRAP"] % (True, script), "sandbox-bootstrap", "exec")
        self.assertIn("MAX_FILES=4096\n", script)
        self.assertIn("MAX_TREE=16777216\n", script)
        self.assertIn("files[entry]=base64.b64encode", script)


if __name__ == "__main__":
    unittest.main(verbosity=2)
