"""Pure tests of the bounded Pi transfer format and offline provisioner inputs."""

import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import provision

BOOT = "6b8980b1-841a-43af-92c4-9bf7a7b190de"
OTHER_BOOT = "7b8980b1-841a-43af-92c4-9bf7a7b190de"


def fake_elf(machine=183):
    binary = bytearray(64)
    binary[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", binary, 16, 3, machine, 1)
    return bytes(binary)


class ProvisionTest(unittest.TestCase):
    def test_reject_unknown_archive(self):
        with self.assertRaisesRegex(ValueError,"Expected the tested"):
            provision.archive_runtime(self.node)

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name).resolve()
        self.node = self.root / "node"
        self.node.write_bytes(fake_elf())
        self.package = self.root / "package"
        self.bundle = self.package / "dist" / "bundle"
        self.chunks = self.bundle / "chunks"
        self.chunks.mkdir(parents=True)
        for filename in ("cli.js", "rpc-entry.js", "index.js"):
            (self.bundle / filename).write_text("export {};")
        (self.chunks / "chunk.js").write_text("export {};")
        (self.package / "package.json").write_text(json.dumps({
            "name": provision.PI_NAME, "version": provision.PI_VERSION
        }))
        self.runner = self.root / "runner"
        self.runner.mkdir()
        (self.runner / "offline.mjs").write_text("offline")
        (self.runner / "provider.mjs").write_text("provider")
        self.stage = self.root / "stage"
        self.stage.mkdir()

    def encode(self, sha=None):
        return provision.encode_payload(self.node, sha or hashlib.sha256(self.node.read_bytes()).hexdigest(),
                                        self.package, self.runner, BOOT)

    def test_transfer_and_readback(self):
        payload, header = self.encode()
        result = provision.unpack_payload(io.BytesIO(payload), self.stage, BOOT)
        self.assertEqual(result, header)
        self.assertEqual(json.loads((self.stage / "manifest.json").read_text()), header)
        self.assertEqual((self.stage / "node").stat().st_mode & 0o777, 0o555)
        self.assertEqual((self.stage / "provider.mjs").stat().st_mode & 0o777, 0o444)
        for name, (size, sha) in header["files"].items():
            output = self.stage / name
            self.assertEqual(provision.file_digest(output), sha)
            self.assertEqual(output.stat().st_size, size)

    def test_wrong_sha_and_wrong_machine(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.encode("0" * 64)
        self.node.write_bytes(fake_elf(62))
        with self.assertRaisesRegex(ValueError, "Linux ARM64"):
            self.encode()

    def test_missing_or_wrong_package_version(self):
        (self.package / "package.json").write_text(json.dumps({"name": provision.PI_NAME, "version": "2.0.0"}))
        with self.assertRaisesRegex(ValueError, "1.10.0"):
            self.encode()

    def test_symlink_and_hardlink(self):
        link = self.chunks / "link.js"
        link.symlink_to(self.chunks / "chunk.js")
        with self.assertRaisesRegex(ValueError, "symlink-free"):
            self.encode()
        link.unlink()
        os.link(self.chunks / "chunk.js", link)
        with self.assertRaisesRegex(ValueError, "regular file"):
            self.encode()

    def test_oversize_manifest_and_traversal(self):
        _, header = self.encode()
        header["files"]["node"][0] = provision.MAX_NODE + 1
        with self.assertRaisesRegex(ValueError, "size limit"):
            provision.check_header(header)
        _, header = self.encode()
        header["files"]["../escape.mjs"] = [1, "0" * 64]
        with self.assertRaisesRegex(ValueError, "Invalid install path"):
            provision.check_header(header)

    def test_boot_mismatch_does_not_write_any_files(self):
        payload, _ = self.encode()
        with self.assertRaisesRegex(ValueError, "restarted"):
            provision.unpack_payload(io.BytesIO(payload), self.stage, OTHER_BOOT)
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_guest_checks_checksum(self):
        payload, _ = self.encode()
        payload = payload[:-1] + b"X"
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            provision.unpack_payload(io.BytesIO(payload), self.stage, BOOT)

    def test_refuses_truncated_or_appended_data(self):
        payload, _ = self.encode()
        with self.assertRaisesRegex(ValueError, "ended early"):
            provision.unpack_payload(io.BytesIO(payload[:-1]), self.stage, BOOT)
        target = self.root / "appended"
        target.mkdir()
        with self.assertRaisesRegex(ValueError, "Unexpected data"):
            provision.unpack_payload(io.BytesIO(payload + b"extra"), target, BOOT)

    def test_unpack_never_overwrites_existing_files(self):
        payload, _ = self.encode()
        target = self.stage / "node"
        target.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            provision.unpack_payload(io.BytesIO(payload), self.stage, BOOT)
        self.assertEqual(target.read_bytes(), b"keep")

    def test_guest_source_requires_no_file_context(self):
        code = provision.guest_source()
        self.assertTrue(code.endswith("\ninstall_guest()\n"))
        namespace = {}
        exec(compile(code.removesuffix("\ninstall_guest()\n"), "<guest installer>", "exec"), namespace)
        self.assertTrue(callable(namespace["install_guest"]))


if __name__ == "__main__":
    unittest.main()
