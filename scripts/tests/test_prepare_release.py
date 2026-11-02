"""Exercise packaging boundaries with disposable Git repositories."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("prepare_release", Path(__file__).resolve().parents[1] / "prepare_release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleasePackaging(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repo"
        self.root.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.root / ".gitignore").write_text("/work/\n/.state/\n/outputs/\n")
        (self.root / "go.mod").write_text("module example.invalid/test\n")
        self.commit()
        self.output = Path(self.temp.name) / "candidate"

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, stderr=subprocess.DEVNULL)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")

    def prepare(self, output=None):
        return release.prepare(self.root, output or self.output, "0.1.0-alpha.1")

    def test_reproducible_and_excludes_ignored_private_state(self):
        for name in ("work", ".state", "outputs"):
            (self.root / name).mkdir()
            (self.root / name / "private").write_text("fixture private data")
        first = self.prepare()
        second = Path(self.temp.name) / "second"
        self.assertEqual(first, self.prepare(second))
        for path in self.output.iterdir():
            self.assertEqual(path.read_bytes(), (second / path.name).read_bytes())
        with tarfile.open(next(self.output.glob("*.tar.gz"))) as tar:
            self.assertFalse(any("private" in name for name in tar.getnames()))
        self.assertIn("go.mod", first["dependency_pin_sha256"])

    def test_dirty_source_and_untracked_files_refused(self):
        (self.root / "untracked").write_text("not committed")
        with self.assertRaisesRegex(ValueError, "source changes"):
            self.prepare()
        (self.root / "untracked").unlink()
        (self.root / "go.mod").write_text("modified")
        with self.assertRaisesRegex(ValueError, "source changes"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_tracked_private_data_and_symlinks_refused(self):
        (self.root / ".state").mkdir()
        (self.root / ".state" / "secret").write_text("fixture")
        self.git("add", "-f", ".state/secret")
        self.git("commit", "-qm", "unsafe fixture")
        with self.assertRaisesRegex(ValueError, "Private"):
            self.prepare()
        self.git("rm", "-r", ".state")
        (self.root / "link").symlink_to("/etc/passwd")
        self.commit()
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            self.prepare()

    def test_nested_source_does_not_archive_unrelated_parent(self):
        # The nested tree is ignored by the parent, so parent status is clean.
        # Without an exact-root check, packaging would archive the parent.
        with (self.root / ".gitignore").open("a") as ignore:
            ignore.write("/.nested/\n")
        self.commit()
        nested = self.root / ".nested"
        nested.mkdir()
        (nested / "source.txt").write_text("nested source only")
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.root / ".git"), "GIT_WORK_TREE": str(nested)}):
            with self.assertRaisesRegex(ValueError, "Git repository top-level directory"):
                release.prepare(nested, self.output, "0.1.0-alpha.1")
        self.assertFalse(self.output.exists())
        self.assertEqual((nested / "source.txt").read_text(), "nested source only")

    def test_source_without_git_is_refused_before_output_creation(self):
        source = Path(self.temp.name) / "extracted"
        source.mkdir()
        with self.assertRaisesRegex(ValueError, "Git repository top-level directory"):
            release.prepare(source, self.output, "0.1.0-alpha.1")
        self.assertFalse(self.output.exists())

    def test_existing_output_and_stable_version_refused(self):
        self.output.mkdir()
        with self.assertRaisesRegex(ValueError, "already exist"):
            self.prepare()
        with self.assertRaisesRegex(ValueError, "experimental"):
            release.prepare(self.root, self.output, "1.0.0")

    def test_symlinked_output_parent_is_refused_before_temporary_stage(self):
        unrelated = Path(self.temp.name) / "unrelated"
        unrelated.mkdir()
        sentinel = unrelated / "sentinel"
        sentinel.write_text("preserve")
        parent = Path(self.temp.name) / "linked-parent"
        parent.symlink_to(unrelated, target_is_directory=True)
        with mock.patch.object(release.tempfile, "TemporaryDirectory") as staging:
            with self.assertRaisesRegex(ValueError, "parent must not be a symlink"):
                self.prepare(parent / "candidate")
            staging.assert_not_called()
        self.assertEqual(sentinel.read_text(), "preserve")
        self.assertEqual([p.name for p in unrelated.iterdir()], ["sentinel"])

    def test_publication_refuses_competing_empty_directory(self):
        original_publish = release.publish_directory
        competing_inode = []

        def compete_at_publication(stage, output):
            output.mkdir(mode=0o700)
            competing_inode.append(output.stat().st_ino)
            return original_publish(stage, output)

        with mock.patch.object(release, "publish_directory", side_effect=compete_at_publication):
            with self.assertRaisesRegex(ValueError, "already exist"):
                self.prepare()
        self.assertEqual(self.output.stat().st_ino, competing_inode[0])
        self.assertEqual(list(self.output.iterdir()), [])

    def test_publication_refuses_competing_symlink(self):
        original_publish = release.publish_directory
        unrelated = Path(self.temp.name) / "unrelated"
        unrelated.mkdir()
        sentinel = unrelated / "sentinel"
        sentinel.write_text("preserve")

        def compete_at_publication(stage, output):
            output.symlink_to(unrelated, target_is_directory=True)
            return original_publish(stage, output)

        with mock.patch.object(release, "publish_directory", side_effect=compete_at_publication):
            with self.assertRaisesRegex(ValueError, "already exist"):
                self.prepare()
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(sentinel.read_text(), "preserve")
        self.assertEqual([p.name for p in unrelated.iterdir()], ["sentinel"])

    def test_publication_fails_closed_on_unsupported_platform(self):
        with mock.patch.object(release.sys, "platform", "unsupported"):
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                self.prepare()
        self.assertFalse(self.output.exists())

    def test_publication_fails_closed_if_native_rename_is_missing(self):
        with mock.patch.object(release.ctypes, "CDLL", return_value=object()):
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                self.prepare()
        self.assertFalse(self.output.exists())

    def test_post_publication_swap_is_reported_without_touching_target(self):
        unrelated = Path(self.temp.name) / "unrelated"
        unrelated.mkdir()
        (unrelated / "sentinel").write_text("preserve")
        moved = Path(self.temp.name) / "moved-output"
        original_stat = os.stat
        swapped = []

        def swap_before_postcheck(path, *args, **kwargs):
            if path == self.output.name and kwargs.get("dir_fd") is not None and not swapped and os.path.lexists(self.output):
                self.output.rename(moved)
                self.output.symlink_to(unrelated, target_is_directory=True)
                swapped.append(True)
            return original_stat(path, *args, **kwargs)

        with mock.patch.object(release.os, "stat", side_effect=swap_before_postcheck):
            with self.assertRaisesRegex(RuntimeError, "changed during staging"):
                self.prepare()
        self.assertTrue(self.output.is_symlink())
        self.assertEqual((unrelated / "sentinel").read_text(), "preserve")
        self.assertEqual([p.name for p in unrelated.iterdir()], ["sentinel"])
        self.assertTrue((moved / "SHA256SUMS").is_file())

    def test_manifest_and_archive_remain_bound_if_head_moves(self):
        original = self.git("rev-parse", "HEAD").decode().strip()
        original_tree = self.git("rev-parse", "HEAD^{tree}").decode().strip()
        (self.root / "go.mod").write_text("module example.invalid/later\n")
        self.commit()
        later = self.git("rev-parse", "HEAD").decode().strip()
        self.git("reset", "--hard", original)
        real_git = release.git

        def move_head_after_resolution(root, *args, **kwargs):
            result = real_git(root, *args, **kwargs)
            if args == ("rev-parse", "--verify", "HEAD^{commit}"):
                self.git("reset", "--hard", later)
            return result

        with mock.patch.object(release, "git", side_effect=move_head_after_resolution):
            manifest = self.prepare()
        self.assertEqual(manifest["source_commit"], original)
        self.assertEqual(manifest["source_tree"], original_tree)
        with tarfile.open(next(self.output.glob("*.tar.gz"))) as tar:
            source = tar.extractfile("toolify-0.1.0-alpha.1/go.mod").read()
        self.assertEqual(source, b"module example.invalid/test\n")

    def test_force_tracked_environment_secrets_are_refused(self):
        private = self.root / "config" / ".env.production"
        private.parent.mkdir()
        private.write_text("fixture only")
        self.git("add", "-f", "config/.env.production")
        self.git("commit", "-qm", "unsafe environment fixture")
        with self.assertRaisesRegex(ValueError, "Private"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_example_environment_file_is_permitted(self):
        (self.root / ".env.example").write_text("EXAMPLE=replace-me\n")
        self.commit()
        self.prepare()
        with tarfile.open(next(self.output.glob("*.tar.gz"))) as tar:
            self.assertIn("toolify-0.1.0-alpha.1/.env.example", tar.getnames())


if __name__ == "__main__":
    unittest.main()
