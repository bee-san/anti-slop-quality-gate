#!/usr/bin/env python3
"""Tests for the Anti-Slop Quality Gate."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "antislop_quality_gate.py"
SPEC = importlib.util.spec_from_file_location("antislop_quality_gate", SCRIPT)
assert SPEC and SPEC.loader
GATE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GATE
SPEC.loader.exec_module(GATE)


def init_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.name", "Fixture"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=path, check=True)
    (path / "README.md").write_text("fixture\n")
    subprocess.run(["git", "add", "README.md"], cwd=path, check=True)
    subprocess.run(["git", "commit", "-qm", "fixture baseline"], cwd=path, check=True)


class AntiSlopQualityGateTests(unittest.TestCase):
    def test_production_code_changed_ignores_test_only_changes(self) -> None:
        self.assertFalse(GATE.production_code_changed([Path("tests/test_example.py")]))
        self.assertTrue(GATE.production_code_changed([Path("src/example.py")]))

    def test_static_scan_finds_hardcoded_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "app.py"
            source.write_text('api_key = "fixture-secret-value"\n')
            findings = GATE.static_scan(root, [source])
        self.assertTrue(any(item.rule == "possible_hardcoded_secret" for item in findings))

    def test_gate_passes_changed_python_with_passing_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            init_repo(repo)
            (repo / "app.py").write_text("def add(a, b):\n    return a + b\n")
            tests = repo / "tests"
            tests.mkdir()
            (tests / "test_app.py").write_text(
                "from app import add\n\ndef test_add():\n    assert add(2, 3) == 5\n"
            )
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(repo), "--json"],
                text=True,
                capture_output=True,
                check=False,
                timeout=120,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["gate"], "PASS")

    def test_gate_fails_closed_when_changed_code_has_no_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            init_repo(repo)
            (repo / "app.py").write_text("def answer():\n    return 42\n")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(repo), "--json"],
                text=True,
                capture_output=True,
                check=False,
                timeout=120,
            )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertIn("production code changed but no tests were detected/run", report["fail_reasons"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
