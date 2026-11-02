"""Run the example's explicit-file tests and controlled broker fixtures."""
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]


class OpenMeteoSourceTests(unittest.TestCase):
    def test_forecast_and_geocoding_sources(self):
        # The example Go files have //go:build ignore and are compiled by
        # explicit file path. The helper also runs the deterministic tests.
        subprocess.run(
            [sys.executable, str(ROOT / "examples/open-meteo/test_sources.py")],
            cwd=ROOT,
            check=True,
            timeout=240,
        )


if __name__ == "__main__":
    unittest.main()
