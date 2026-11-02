"""Exercise offline copying with synthetic state only."""
import fcntl
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import offline_state_copy as offline


class OfflineStateCopy(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "state"
        self.source.mkdir(mode=0o700)
        (self.source / "service.lock").write_bytes(b"")
        (self.source / "service.lock").chmod(0o600)
        (self.source / "owner.token").write_bytes(b"generated-token")
        (self.source / "owner.token").chmod(0o600)
        subdir = self.source / "evidence"
        subdir.mkdir(mode=0o700)
        (subdir / "artifact").write_bytes(b"generated-artifact\x00")
        (subdir / "artifact").chmod(0o640)
        self.output = self.root / "copy"

    def test_copy_and_restore_preserve_bytes_and_modes(self):
        self.assertEqual(offline.copy_offline(self.source, self.output)["status"], "copied")
        restored = self.root / "restored"
        offline.copy_offline(self.output, restored)
        for path in (self.output, restored):
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
            self.assertEqual((path / "owner.token").read_bytes(), b"generated-token")
            self.assertEqual((path / "owner.token").stat().st_mode & 0o777, 0o600)
            self.assertEqual((path / "evidence/artifact").read_bytes(), b"generated-artifact\x00")
            self.assertEqual((path / "evidence/artifact").stat().st_mode & 0o777, 0o640)

    def test_held_service_lock_refuses_copy(self):
        with (self.source / "service.lock").open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, "stop the service"):
                offline.copy_offline(self.source, self.output)
        self.assertFalse(self.output.exists())
        self.assertEqual((self.source / "owner.token").read_bytes(), b"generated-token")

    def test_existing_missing_and_linked_paths_are_refused(self):
        self.output.mkdir()
        (self.output / "sentinel").write_text("preserve")
        with self.assertRaisesRegex(RuntimeError, "already exist"):
            offline.copy_offline(self.source, self.output)
        self.assertEqual((self.output / "sentinel").read_text(), "preserve")
        with self.assertRaisesRegex(RuntimeError, "outside"):
            offline.copy_offline(self.source, self.source / "nested")
        link = self.root / "parent-link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "parent"):
            offline.copy_offline(self.source, link / "other-copy")
        (self.source / "service.lock").unlink()
        with self.assertRaises(FileNotFoundError):
            offline.copy_offline(self.source, self.root / "missing-lock")
        self.assertFalse((self.source / "service.lock").exists())

    def test_symlinks_and_special_files_are_refused(self):
        external = self.root / "external"
        external.write_text("preserve")
        (self.source / "link").symlink_to(external)
        with self.assertRaisesRegex(RuntimeError, "unsupported"):
            offline.copy_offline(self.source, self.output)
        self.assertEqual(external.read_text(), "preserve")
        (self.source / "link").unlink()
        os.mkfifo(self.source / "fifo")
        with self.assertRaisesRegex(RuntimeError, "unsupported"):
            offline.copy_offline(self.source, self.output)
        self.assertFalse(self.output.exists())

    def test_linked_lock_and_nonprivate_root_are_refused(self):
        lock = self.source / "service.lock"
        lock.unlink()
        target = self.root / "other-lock"
        target.write_bytes(b"preserve")
        lock.symlink_to(target)
        with self.assertRaises(OSError):
            offline.copy_offline(self.source, self.output)
        self.assertEqual(target.read_bytes(), b"preserve")
        lock.unlink()
        lock.write_bytes(b"")
        self.source.chmod(0o755)
        with self.assertRaisesRegex(RuntimeError, "private"):
            offline.copy_offline(self.source, self.output)
        self.assertFalse(self.output.exists())

    def test_hard_links_are_refused(self):
        artifact = self.source / "evidence/artifact"
        alias = self.root / "artifact-alias"
        os.link(artifact, alias)
        with self.assertRaisesRegex(RuntimeError, "hard-linked"):
            offline.copy_offline(self.source, self.output)
        self.assertEqual(alias.read_bytes(), b"generated-artifact\x00")
        self.assertFalse(self.output.exists())

    def test_fifo_swaps_do_not_block(self):
        # Each case has separate generated state; a subprocess timeout bounds
        # failures if a FIFO open accidentally becomes blocking.
        script = r'''
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import offline_state_copy as module
source, output, target, target_path = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], Path(sys.argv[5])
real_open = module.os.open
injected = False
def swap(path, flags, *args, **kwargs):
    global injected
    if path == target and kwargs.get("dir_fd") is not None:
        # Verify this descriptor refers to the intended synthetic fixture.
        at = os.stat(path, dir_fd=kwargs["dir_fd"], follow_symlinks=False)
        expected = target_path.stat()
        assert (at.st_dev, at.st_ino) == (expected.st_dev, expected.st_ino)
        # Absolute fixture paths avoid mkfifo(dir_fd=...), which is unavailable
        # in some supported macOS Python builds.
        target_path.unlink()
        os.mkfifo(target_path)
        injected = True
    return real_open(path, flags, *args, **kwargs)
module.os.open = swap
try:
    module.copy_offline(source, output)
except RuntimeError as error:
    expected = "Existing regular service.lock is required" if target == "service.lock" else "State file changed during copy"
    if injected and expected in str(error):
        print("fifo replacement created and refused")
        sys.exit(0)
    raise
raise AssertionError("FIFO replacement was not refused")
'''
        for name in ("service.lock", "artifact"):
            with self.subTest(name=name):
                case = self.root / ("fifo-case-" + name)
                shutil.copytree(self.source, case)
                output = self.root / ("fifo-output-" + name)
                target = case / name if name == "service.lock" else case / "evidence" / name
                result = subprocess.run([sys.executable, "-I", "-c", script, str(Path(offline.__file__).parent),
                                         str(case), str(output), name, str(target)], timeout=5, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("fifo replacement created and refused", result.stdout)
                self.assertTrue(stat.S_ISFIFO(target.lstat().st_mode))
                self.assertFalse(output.exists())

    def test_source_root_mode_change_refused(self):
        real_inventory = offline.inventory
        changed = False

        def alter(fd, destination=None, prefix=()):
            nonlocal changed
            result = real_inventory(fd, destination, prefix)
            if not prefix and destination is not None and not changed:
                self.source.chmod(0o500)
                changed = True
            return result

        with mock.patch.object(offline, "inventory", side_effect=alter):
            with self.assertRaisesRegex(RuntimeError, "directory changed"):
                offline.copy_offline(self.source, self.output)
        self.source.chmod(0o700)
        self.assertFalse(self.output.exists())

    def test_isolated_python_cli_copies(self):
        script = Path(offline.__file__).resolve()
        result = subprocess.run([sys.executable, "-I", str(script), "--source", str(self.source), "--output", str(self.output)],
                                check=True, capture_output=True, text=True)
        self.assertIn('"status": "copied"', result.stdout)
        self.assertEqual((self.output / "owner.token").read_bytes(), b"generated-token")

    def test_competing_destination_is_not_replaced(self):
        real_publish = offline.publish_directory

        def compete(stage, output):
            output.mkdir()
            (output / "sentinel").write_text("preserve")
            real_publish(stage, output)

        with mock.patch.object(offline, "publish_directory", side_effect=compete):
            with self.assertRaisesRegex(ValueError, "already exist"):
                offline.copy_offline(self.source, self.output)
        self.assertEqual((self.output / "sentinel").read_text(), "preserve")
        self.assertFalse(any(p.name.startswith(".offline-state-copy-") for p in self.root.iterdir()))

    def test_source_change_refused_without_output(self):
        real_inventory = offline.inventory
        calls = 0

        def alter(fd, destination=None, prefix=()):
            nonlocal calls
            result = real_inventory(fd, destination, prefix)
            if not prefix:
                calls += 1
                if calls == 1:
                    (self.source / "owner.token").write_bytes(b"changed-synthetic-value")
            return result

        with mock.patch.object(offline, "inventory", side_effect=alter):
            with self.assertRaisesRegex(RuntimeError, "changed"):
                offline.copy_offline(self.source, self.output)
        self.assertEqual((self.source / "owner.token").read_bytes(), b"changed-synthetic-value")
        self.assertFalse(self.output.exists())
        self.assertFalse(any(p.name.startswith(".offline-state-copy-") for p in self.root.iterdir()))

    def test_copy_failure_leaves_source_and_no_output(self):
        with mock.patch.object(offline.os, "fsync", side_effect=OSError("synthetic I/O failure")):
            with self.assertRaisesRegex(OSError, "synthetic I/O failure"):
                offline.copy_offline(self.source, self.output)
        self.assertEqual((self.source / "owner.token").read_bytes(), b"generated-token")
        self.assertEqual((self.source / "evidence/artifact").read_bytes(), b"generated-artifact\x00")
        self.assertFalse(self.output.exists())
        self.assertFalse(any(p.name.startswith(".offline-state-copy-") for p in self.root.iterdir()))


if __name__ == "__main__":
    unittest.main()
