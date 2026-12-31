"""Synthetic tests of the separately invoked host apply utility."""

import ctypes
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import apply

BASE = {"a.py": "before\n", "docs/original.md": "original\n"}
PATCHED = {"a.py": "after\n", "docs/original.md": "original\n",
           "docs/sub/notes.md": "new\n"}


def write_tree(root, files):
    root.mkdir(mode=0o700, parents=True)
    for name, text in files.items():
        file = root / name
        file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        file.write_text(text)


class ApplyTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.target = self.root / "disposable"
        write_tree(self.target, BASE)

    def review(self, after=None, receipt="test receipt"):
        return apply.make_review(self.target, BASE, PATCHED if after is None else after,
                                 "test stage", receipt)

    def test_applies_modification_and_addition(self):
        (self.target / "a.py").chmod(0o750)
        (self.target / ".env").write_text("leave private")
        review = self.review()
        self.assertIn("-before\n+after", review.diff)
        self.assertIn("Create docs/sub/notes.md", review.diff)
        self.assertEqual(apply.apply_review(review), 2)
        self.assertEqual(apply.scan(self.target, True), PATCHED)
        self.assertEqual((self.target / "a.py").stat().st_mode & 0o777, 0o750)
        self.assertEqual((self.target / ".env").read_text(), "leave private")
        self.assertEqual(list(self.root.glob(".vault-apply-*")), [])

    def test_rejects_text_drift_before_mutation(self):
        review = self.review()
        (self.target / "a.py").write_text("different")
        with self.assertRaisesRegex(ValueError, "changed before writing"):
            apply.apply_review(review)
        self.assertFalse((self.target / "docs/sub").exists())

    def test_fingerprint_covers_review_and_content(self):
        good = self.review()
        self.assertNotEqual(good.fingerprint, self.review(receipt="changed upstream receipt").fingerprint)
        self.assertNotEqual(good.fingerprint, self.review(after={**PATCHED, "a.py": "other"}).fingerprint)

    def test_rejects_stale_directory_identity(self):
        review = self.review()
        self.target.rename(self.root / "original")
        write_tree(self.target, BASE)
        with self.assertRaisesRegex(ValueError, "directory changed"):
            apply.apply_review(review)
        self.assertEqual(apply.scan(self.target, True), BASE)

    def test_rejects_symlink_hardlink_and_unsafe_paths(self):
        original = self.target / "a.py"
        link = self.target / "unsafe"
        link.symlink_to(original)
        with self.assertRaises(ValueError):
            apply.apply_review(self.review())
        link.unlink()
        os.link(original, link)
        with self.assertRaises(ValueError):
            apply.apply_review(self.review())
        for name in ("../bad", "dist/entry", "x/node_modules/entry", ".env", "key.pem"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.review(after={**PATCHED, name: "bad"})

    def test_rejects_colliding_case_and_deletion(self):
        (self.target / "docs/SUB").mkdir()
        with self.assertRaisesRegex(ValueError, "collision"):
            apply.apply_review(self.review())
        with self.assertRaisesRegex(ValueError, "deletions"):
            self.review(after={"a.py": "after"})
        self.assertEqual(apply.scan(self.target, True), BASE)

    def test_rejects_special_metadata(self):
        file = self.target / "a.py"
        file.chmod(0o6750)
        with self.assertRaisesRegex(ValueError, "ordinary owner-controlled"):
            apply.apply_review(self.review())

    @unittest.skipUnless(sys.platform == "darwin", "macOS provenance")
    def test_preserves_provenance_and_refuses_any_other_attribute(self):
        changed = self.target / "a.py"
        with changed.open("rb") as handle:
            before = apply.check_metadata(handle.fileno(), file=True)
        apply.apply_review(self.review())
        with changed.open("rb") as handle:
            self.assertEqual(apply.check_metadata(handle.fileno(), file=True), before)
            libc = ctypes.CDLL(None, use_errno=True)
            libc.fsetxattr.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t,
                                      ctypes.c_uint32, ctypes.c_int)
            self.assertEqual(libc.fsetxattr(handle.fileno(), b"com.example.test", b"test", 4, 0, 0), 0)
            with self.assertRaisesRegex(ValueError, "Unsupported extended attributes"):
                apply.check_metadata(handle.fileno(), file=True)

    def test_rejects_unsafe_display_text(self):
        with self.assertRaisesRegex(ValueError, "cannot be safely displayed"):
            self.review(after={**PATCHED, "a.py": "echo\x1b"})
        self.assertIn("\\r", self.review(after={**PATCHED, "a.py": "after\r\n"}).diff)

    def test_rolls_back_mid_apply_failure(self):
        real = apply.install_one

        def fail_after_changes(root, scratch, created, index, write):
            real(root, scratch, created, index, write)
            if index == 1:
                raise OSError("injected failure")

        old = (self.target / "a.py").stat().st_ino
        with patch.object(apply, "install_one", side_effect=fail_after_changes):
            with self.assertRaisesRegex(OSError, "injected failure"):
                apply.apply_review(self.review())
        self.assertEqual(apply.scan(self.target, True), BASE)
        self.assertEqual((self.target / "a.py").stat().st_ino, old)
        self.assertFalse((self.target / "docs/sub").exists())
        self.assertEqual(list(self.root.glob(".vault-apply-*")), [])

    def test_retains_backups_instead_of_clobbering_concurrent_writer(self):
        real = apply.install_one

        def race(root, scratch, created, index, write):
            real(root, scratch, created, index, write)
            if index == 0:
                (self.target / "a.py").write_text("outside writer")
                raise OSError("injected conflict")

        with patch.object(apply, "install_one", side_effect=race):
            with self.assertRaisesRegex(ValueError, "Rollback incomplete"):
                apply.apply_review(self.review())
        self.assertEqual((self.target / "a.py").read_text(), "outside writer")
        backups = list(self.root.glob(".vault-apply-*/0.old"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), "before\n")

    def test_requires_verified_snapshot_and_checks_disposable_baseline(self):
        stage = self.root / "vault" / "review"
        stage.mkdir(parents=True)
        (stage / "receipt.json").write_text("secure local receipt")
        write_tree(stage / "files", PATCHED)
        state = {"base": apply.manifest(BASE), "files": apply.manifest(PATCHED),
                 "reviews": [apply.manifest(PATCHED)]}
        engine = SimpleNamespace(
            status=lambda: {"state": "Stopped"}, verify_review=lambda: stage / "files", state=lambda: state,
            source=self.root / "enrolled", root=self.root / "config", src=self.root / "upstream",
            vol=self.root / "vault", image=self.root / "vault.sparsebundle",
        )
        self.assertEqual(apply.read_review(engine, self.target).stage_id, "review")
        (stage / "files/a.py").write_text("forged")
        with self.assertRaisesRegex(ValueError, "snapshot has drifted"):
            apply.read_review(engine, self.target)
        self.assertEqual(apply.scan(self.target, True), BASE)

    def test_confirmation_is_exact_and_terminal_only(self):
        review = self.review()
        with patch("sys.stdin.isatty", return_value=False):
            with self.assertRaisesRegex(ValueError, "interactive terminal"):
                apply.confirm(review)
        with patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True), patch("builtins.print"):
            with patch("builtins.input", return_value=review.phrase + " "):
                self.assertFalse(apply.confirm(review))
            with patch("builtins.input", return_value=review.phrase):
                self.assertTrue(apply.confirm(review))


if __name__ == "__main__":
    unittest.main()
