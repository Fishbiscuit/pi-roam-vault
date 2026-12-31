"""Fixture-only tests for the standalone OpenCode provisioner. No active VM required."""

from contextlib import ExitStack
from hashlib import sha256
import io
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import provision_opencode as p


def fake_elf(machine=183):
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 2, machine, 1)
    return bytes(header) + b"synthetic fixture only"


class OpenCodeInstallTest(unittest.TestCase):
    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.root = Path(scope.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.host = self.root / "host-artifact"
        self.bin = self.root / "guest-bin-fixture"
        self.bin.mkdir()
        self.binary = fake_elf()
        self.host.write_bytes(self.binary)
        scope.enter_context(patch.object(p, "SIZE", len(self.binary)))
        scope.enter_context(patch.object(p, "SHA256", sha256(self.binary).hexdigest()))
        self.fd = os.open(self.bin, os.O_RDONLY | os.O_DIRECTORY)
        scope.callback(os.close, self.fd)

    def install(self, data=None, check=lambda: True):
        p.store(self.fd, io.BytesIO(self.binary if data is None else data), check)

    def test_verified_host_artifact_stream_rewinds(self):
        with p.verified_binary(self.host) as stream:
            self.assertEqual(stream.read(), self.binary)

    def test_refuses_host_symlink_hardlink_and_wrong_digest(self):
        linked = self.root / "symlink"
        linked.symlink_to(self.host)
        with self.assertRaisesRegex(ValueError, "without links"), p.verified_binary(linked):
            self.fail("symlink accepted")
        hard = self.root / "hardlink"
        os.link(self.host, hard)
        with self.assertRaisesRegex(ValueError, "single-link"), p.verified_binary(hard):
            self.fail("hardlink accepted")
        hard.unlink()
        self.host.write_bytes(self.binary[:-1] + b"x")
        with self.assertRaisesRegex(ValueError, "digest mismatch"), p.verified_binary(self.host):
            self.fail("modified binary accepted")

    def test_rejects_wrong_architecture_before_publication(self):
        with self.assertRaisesRegex(ValueError, "Linux ARM64"):
            self.install(fake_elf(62))
        self.assertEqual(list(self.bin.iterdir()), [])

    def test_publishes_one_read_only_executable_then_refuses_overwrite(self):
        self.install()
        target = self.bin / "opencode"
        self.assertEqual(target.read_bytes(), self.binary)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o555)
        self.assertEqual(target.stat().st_nlink, 1)
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.install()
        self.assertEqual(list(self.bin.iterdir()), [target])

    def test_collision_between_check_and_atomic_publish_keeps_existing_file(self):
        target = self.bin / "opencode"
        def competitor():
            target.write_bytes(b"keep me")
            return True
        with self.assertRaises(FileExistsError):
            self.install(check=competitor)
        self.assertEqual(target.read_bytes(), b"keep me")
        self.assertEqual(list(self.bin.iterdir()), [target])

    def test_rejects_truncated_appended_corrupt_and_changed_guest(self):
        for trial in (self.binary[:-1], self.binary + b"x", self.binary[:-1] + b"x"):
            with self.assertRaises(ValueError):
                self.install(trial)
            self.assertEqual(list(self.bin.iterdir()), [])
        with self.assertRaisesRegex(ValueError, "guest or directory changed"):
            self.install(check=lambda: False)
        self.assertEqual(list(self.bin.iterdir()), [])

    def test_guest_source_stands_alone(self):
        script = p.guest_source()
        self.assertTrue(script.endswith("\nguest_install()\n"))
        scope = {}
        exec(compile(script.removesuffix("\nguest_install()\n"), "<guest provisioner>", "exec"), scope)
        self.assertFalse("provision" in scope)
        self.assertTrue(callable(scope["guest_install"]))


if __name__ == "__main__":
    unittest.main()
