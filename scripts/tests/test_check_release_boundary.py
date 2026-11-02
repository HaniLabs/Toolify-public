"""Release rehearsals must never inherit unrelated repository history."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "check_release.sh"


class ReleaseCheckBoundary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def install_script(self, root):
        scripts = root / "scripts"
        scripts.mkdir(parents=True)
        shutil.copyfile(SCRIPT, scripts / "check_release.sh")
        return scripts / "check_release.sh"

    def run_script(self, script, **overrides):
        env = dict(os.environ)
        env.pop("RELEASE_BASELINE", None)
        # A missing Go binary ensures source/baseline checks happen first.
        env["GO"] = "toolify-missing-test-go"
        env.update(overrides)
        return subprocess.run(["bash", str(script)], env=env, text=True, capture_output=True, timeout=10)

    def test_nested_source_refuses_parent_and_git_overrides(self):
        parent = self.root / "unrelated"
        parent.mkdir()
        subprocess.run(["git", "init", "-q", str(parent)], check=True)
        source = parent / "nested"
        script = self.install_script(source)
        result = self.run_script(script, GIT_DIR=str(parent / ".git"), GIT_WORK_TREE=str(source))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source root to equal the Git repository top-level directory", result.stderr)
        self.assertFalse((source / "work").exists())

    def test_no_repository_is_refused_before_work_is_created(self):
        source = self.root / "extracted"
        script = self.install_script(source)
        result = self.run_script(script)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source root to equal the Git repository top-level directory", result.stderr)
        self.assertFalse((source / "work").exists())

    def test_missing_or_unknown_baseline_fails_closed(self):
        source = self.root / "independent"
        script = self.install_script(source)
        subprocess.run(["git", "init", "-q", str(source)], check=True)
        missing = self.run_script(script)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("RELEASE_BASELINE must name", missing.stderr)
        unknown = self.run_script(script, RELEASE_BASELINE="0" * 40)
        self.assertNotEqual(unknown.returncode, 0)
        self.assertIn("baseline is not present locally", unknown.stderr)
        self.assertFalse((source / "work").exists())


    def test_symbolic_tag_and_unrelated_commit_are_refused(self):
        source = self.root / "independent"
        script = self.install_script(source)
        subprocess.run(["git", "init", "-q", str(source)], check=True)
        def git(*args):
            return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()
        git("config", "user.name", "Fixture")
        git("config", "user.email", "fixture@example.invalid")
        git("commit", "--allow-empty", "-qm", "baseline")
        git("tag", "-a", "fixture-tag", "-m", "fixture")
        tag_id = git("rev-parse", "refs/tags/fixture-tag")
        orphan_id = git("commit-tree", git("rev-parse", "HEAD^{tree}"), "-m", "orphan")
        symbolic = self.run_script(script, RELEASE_BASELINE="HEAD")
        self.assertNotEqual(symbolic.returncode, 0)
        self.assertIn("full lowercase immutable commit ID", symbolic.stderr)
        tagged = self.run_script(script, RELEASE_BASELINE=tag_id)
        self.assertNotEqual(tagged.returncode, 0)
        self.assertIn("must identify a commit object", tagged.stderr)
        orphan = self.run_script(script, RELEASE_BASELINE=orphan_id)
        self.assertNotEqual(orphan.returncode, 0)
        self.assertIn("must be an ancestor", orphan.stderr)
        self.assertFalse((source / "work").exists())

    def test_self_baseline_is_explicitly_labeled_before_tool_lookup(self):
        source = self.root / "independent"
        script = self.install_script(source)
        subprocess.run(["git", "init", "-q", str(source)], check=True)
        for key, value in (("user.name", "Fixture"), ("user.email", "fixture@example.invalid")):
            subprocess.run(["git", "-C", str(source), "config", key, value], check=True)
        subprocess.run(["git", "-C", str(source), "commit", "--allow-empty", "-qm", "fixture"], check=True)
        commit = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        result = self.run_script(script, RELEASE_BASELINE=commit)
        # Deliberately missing Go prevents a build; label must precede it.
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FIRST-SOURCE SELF-REHEARSAL", result.stderr)
        self.assertIn("does not test a prior version", result.stderr)
        self.assertFalse((source / "work").exists())


if __name__ == "__main__":
    unittest.main()
