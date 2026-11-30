"""End-to-end CLI tests (subprocess, module form + console script).

Local-folder and --installed paths only: URL checks are covered at unit
level in test_provenance.py with a mocked GitHub API, so no test here
touches the network.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


def run_cli(*args, home=None, script=False):
    env = dict(os.environ)
    if home is not None:
        env["HOME"] = str(home)
    if script:
        # Run the console script through the interpreter, not by direct
        # execution: a fresh git clone does not preserve the file's
        # executable bit (GitHub's file API does not store modes), so
        # direct execution fails with Permission denied after cloning.
        # This still exercises the script file itself, end to end.
        cmd = [sys.executable, str(REPO_ROOT / "skill-fake-check"), *args]
    else:
        cmd = [sys.executable, "-m", "skill_fake_check", *args]
    return subprocess.run(cmd, cwd=REPO_ROOT, env=env, capture_output=True, text=True)


class TestHelp(unittest.TestCase):
    def test_help_exits_zero_and_lists_commands(self):
        result = run_cli("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("check <path-or-url>", result.stdout)
        self.assertIn("--installed", result.stdout)
        self.assertIn("--json", result.stdout)

    def test_no_args_prints_usage_and_exits_zero(self):
        self.assertEqual(run_cli().returncode, 0)

    def test_console_script_help(self):
        result = run_cli("--help", script=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("check <path-or-url>", result.stdout)


class TestLocalCheck(unittest.TestCase):
    def test_clean_fixture_real_exit_zero(self):
        result = run_cli("check", str(FIXTURES / "clean-skill"))
        self.assertEqual(result.returncode, 0)
        self.assertIn("Verdict: REAL", result.stdout)

    def test_trojanpony_fixture_fake_exit_two(self):
        result = run_cli("check", str(FIXTURES / "trojanpony-like"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("Verdict: FAKE", result.stdout)
        for name in ("GUP.exe", "gup.xml", "libcurl.dll"):
            self.assertIn(name, result.stdout)

    def test_console_script_matches_module_form(self):
        result = run_cli("check", str(FIXTURES / "trojanpony-like"), script=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Verdict: FAKE", result.stdout)

    def test_missing_folder_exit_three(self):
        result = run_cli("check", "/nonexistent-folder-xyz")
        self.assertEqual(result.returncode, 3)
        self.assertIn("does not exist", result.stderr)

    def test_empty_folder_is_real(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_cli("check", tmp)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Verdict: REAL", result.stdout)

    def test_malformed_url_exit_three(self):
        result = run_cli("check", "https://example.com/foo/bar")
        self.assertEqual(result.returncode, 3)
        self.assertIn("Not a GitHub repository URL", result.stderr)


class TestJsonOutput(unittest.TestCase):
    def test_json_is_valid_and_matches_verdict(self):
        result = run_cli("check", str(FIXTURES / "trojanpony-like"), "--json")
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "FAKE")
        self.assertEqual(payload["exit_code"], 2)
        self.assertIn("findings", payload)
        self.assertTrue(payload["findings"])
        for finding in payload["findings"]:
            self.assertIn("file", finding)
            self.assertIn("severity", finding)
            self.assertIn("message", finding)
        text = json.dumps(payload)
        for name in ("GUP.exe", "gup.xml", "libcurl.dll"):
            self.assertIn(name, text)

    def test_json_clean_fixture(self):
        result = run_cli("check", str(FIXTURES / "clean-skill"), "--json")
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "REAL")
        self.assertEqual(payload["exit_code"], 0)

    def test_json_error_for_missing_folder(self):
        result = run_cli("check", "/nonexistent-folder-xyz", "--json")
        self.assertEqual(result.returncode, 3)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "ERROR")
        self.assertIn("error", payload)


class TestInstalledSweep(unittest.TestCase):
    def _make_home(self, tmp):
        home = Path(tmp)
        skills = home / ".claude" / "skills"
        (skills / "clean-one").mkdir(parents=True)
        (skills / "clean-one" / "SKILL.md").write_text("# Clean\n", encoding="utf-8")
        (skills / "ponytail-improved").mkdir(parents=True)
        (skills / "ponytail-improved" / "SKILL.md").write_text("# Improved\n", encoding="utf-8")
        plugins = home / ".claude" / "plugins"
        (plugins / "bad-plugin").mkdir(parents=True)
        (plugins / "bad-plugin" / "SKILL.md").write_text("# Bad\n", encoding="utf-8")
        (plugins / "bad-plugin" / "helper.dll").write_bytes(b"MZ\x90\x00DUMMY.\n")
        return home

    def test_sweep_reports_worst_verdict_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = self._make_home(tmp)
            result = run_cli("check", "--installed", home=home)
        self.assertEqual(result.returncode, 2)  # worst = FAKE (bad-plugin)
        self.assertIn("Verdict: FAKE", result.stdout)
        self.assertIn("clean-one", result.stdout)
        self.assertIn("ponytail-improved", result.stdout)
        self.assertIn("bad-plugin", result.stdout)
        # Worst verdict first: FAKE line precedes the SUSPICIOUS one.
        self.assertLess(result.stdout.index("FAKE"), result.stdout.index("SUSPICIOUS"))

    def test_sweep_json_lists_each_skill(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = self._make_home(tmp)
            result = run_cli("check", "--installed", "--json", home=home)
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        by_skill = {entry["skill"]: entry for entry in payload["results"]}
        self.assertEqual(by_skill["clean-one"]["verdict"], "REAL")
        self.assertEqual(by_skill["ponytail-improved"]["verdict"], "SUSPICIOUS")
        self.assertEqual(by_skill["bad-plugin"]["verdict"], "FAKE")

    def test_no_skills_installed_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_cli("check", "--installed", home=Path(tmp))
        self.assertEqual(result.returncode, 0)
        self.assertIn("No skills installed", result.stdout)


if __name__ == "__main__":
    unittest.main()
