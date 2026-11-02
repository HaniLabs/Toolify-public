"""Release fixture adaptation must be bounded to the temporary baseline copy."""
from pathlib import Path
import tempfile
import unittest

from scripts.adapt_release_fixture import adapt


class ReleaseFixtureModule(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.candidate_mod = self.root / "candidate.mod"
        self.baseline_mod = self.root / "baseline.mod"
        self.source = self.root / "fixture.go"
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.output = self.scratch / "scripts" / "release_fixture" / "main.go"

    def adapt(self):
        adapt(
            self.candidate_mod,
            self.baseline_mod,
            self.source,
            self.scratch,
            Path("scripts/release_fixture/main.go"),
        )

    def write_modules(self, candidate="example.invalid/current/toolify", baseline="example.invalid/old/toolify"):
        self.candidate_mod.write_text(f"module {candidate}\n\ngo 1.26.0\n", encoding="utf-8")
        self.baseline_mod.write_text(f"module {baseline}\n\ngo 1.26.0\n", encoding="utf-8")

    def test_different_modules_rewrite_only_copied_import_paths(self):
        self.write_modules()
        source = '''package main
// "example.invalid/current/toolify/internal/untouched" is documentation.
import (
    "example.invalid/current/toolify/internal/evidence"
    alias "example.invalid/current/toolify/internal/service"
    "fmt"
)
func main() {}
'''
        self.source.write_text(source, encoding="utf-8")

        self.adapt()

        output = self.output.read_text(encoding="utf-8")
        self.assertIn('"example.invalid/old/toolify/internal/evidence"', output)
        self.assertIn('alias "example.invalid/old/toolify/internal/service"', output)
        self.assertIn('"example.invalid/current/toolify/internal/untouched"', output)
        self.assertIn('"fmt"', output)
        self.assertEqual(self.source.read_text(encoding="utf-8"), source)
        self.assertEqual(self.baseline_mod.read_text(encoding="utf-8"), "module example.invalid/old/toolify\n\ngo 1.26.0\n")

    def test_same_module_keeps_imports_unchanged(self):
        module = "example.invalid/current/toolify"
        self.write_modules(module, module)
        source = 'package main\nimport "example.invalid/current/toolify/internal/service"\n'
        self.source.write_text(source, encoding="utf-8")

        self.adapt()

        self.assertEqual(self.output.read_text(encoding="utf-8"), source)

    def test_missing_candidate_import_fails_closed(self):
        self.write_modules()
        self.source.write_text('package main\nimport "fmt"\n', encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "missing candidate module imports"):
            self.adapt()
        self.assertFalse(self.output.exists())

    def test_mixed_candidate_and_baseline_imports_are_ambiguous(self):
        self.write_modules()
        source = '''package main
import (
    "example.invalid/current/toolify/internal/service"
    "example.invalid/old/toolify/internal/evidence"
)
'''
        self.source.write_text(source, encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "both candidate and baseline"):
            self.adapt()
        self.assertFalse(self.output.exists())

    def test_ambiguous_or_unsafe_module_identity_is_rejected(self):
        self.write_modules()
        self.candidate_mod.write_text(
            "module example.invalid/current/toolify\nmodule example.invalid/other/toolify\n",
            encoding="utf-8",
        )
        self.source.write_text(
            'package main\nimport "example.invalid/current/toolify/internal/service"\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "unambiguous module directive"):
            self.adapt()

        self.write_modules(candidate="../../unsafe")
        with self.assertRaisesRegex(ValueError, "safe import path"):
            self.adapt()
        self.assertFalse(self.output.exists())

    def test_unsupported_import_syntax_is_rejected(self):
        self.write_modules()
        self.source.write_text('package main\nimport (\n    foo\n)\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unsupported or malformed import"):
            self.adapt()
        self.assertFalse(self.output.exists())

    def test_ancestor_symlink_is_refused_without_external_write(self):
        self.write_modules()
        self.source.write_text(
            'package main\nimport "example.invalid/current/toolify/internal/service"\n',
            encoding="utf-8",
        )
        outside = self.root / "outside"
        outside.mkdir()
        (self.scratch / "scripts").symlink_to(outside, target_is_directory=True)

        with self.assertRaisesRegex(ValueError, "symlink or non-directory parent"):
            self.adapt()
        self.assertFalse((outside / "release_fixture" / "main.go").exists())
        self.assertEqual(list(outside.iterdir()), [])

    def test_final_target_symlink_is_refused_without_external_write(self):
        self.write_modules()
        self.source.write_text(
            'package main\nimport "example.invalid/current/toolify/internal/service"\n',
            encoding="utf-8",
        )
        fixture_dir = self.output.parent
        fixture_dir.mkdir(parents=True)
        outside = self.root / "outside.go"
        outside.write_text("preserve this file\n", encoding="utf-8")
        self.output.symlink_to(outside)

        with self.assertRaisesRegex(ValueError, "output target is a symlink"):
            self.adapt()
        self.assertEqual(outside.read_text(encoding="utf-8"), "preserve this file\n")


if __name__ == "__main__":
    unittest.main()
