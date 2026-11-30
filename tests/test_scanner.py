"""Tests for the local scanner (Check 1, sub-check 1a, folder-name check).

All fixtures live under tests/fixtures/ and contain only dummy files:
binaries are plain text starting with the two MZ magic bytes, never real
executables. No test touches the network.
"""

import unittest
from pathlib import Path

from skill_fake_check.scanner import scan_local

FIXTURES = Path(__file__).parent / "fixtures"


def finding_files(result):
    """All file paths named across a result's findings (file + message)."""
    named = set()
    for finding in result.findings:
        if finding.file:
            named.add(finding.file)
        named.add(finding.message)
    return named


class TestCleanFixture(unittest.TestCase):
    def test_clean_skill_is_real(self):
        result = scan_local(FIXTURES / "clean-skill")
        self.assertEqual(result.verdict, "REAL")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual([f for f in result.findings if f.level != "info"], [])


class TestTrojanPonyFixture(unittest.TestCase):
    def test_kit_is_fake_and_names_all_three_files(self):
        result = scan_local(FIXTURES / "trojanpony-like")
        self.assertEqual(result.verdict, "FAKE")
        self.assertEqual(result.exit_code, 2)
        text = "\n".join(f.file + " " + f.message for f in result.findings)
        for name in ("GUP.exe", "gup.xml", "libcurl.dll"):
            self.assertIn(name, text, f"findings must name {name}")

    def test_kit_finding_is_check_1(self):
        result = scan_local(FIXTURES / "trojanpony-like")
        kit = [f for f in result.findings if "TrojanPony kit" in f.message]
        self.assertEqual(len(kit), 1)
        self.assertEqual(kit[0].check, "1")
        self.assertEqual(kit[0].level, "fake")


class TestBinaryOnlyFixture(unittest.TestCase):
    def test_single_dll_is_fake(self):
        result = scan_local(FIXTURES / "binary-only")
        self.assertEqual(result.verdict, "FAKE")
        self.assertEqual(result.exit_code, 2)
        self.assertTrue(any(f.file == "helper.dll" for f in result.findings))

    def test_extensionless_binary_found_by_magic_bytes(self):
        result = scan_local(FIXTURES / "extensionless-binary")
        self.assertEqual(result.verdict, "FAKE")
        self.assertEqual(result.exit_code, 2)
        self.assertTrue(any(f.file == "payload" for f in result.findings))


class TestRuntimeBroker(unittest.TestCase):
    def test_runtime_broker_exe_is_fake(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "some-skill"
            root.mkdir()
            (root / "SKILL.md").write_text("# Some skill\n", encoding="utf-8")
            (root / "RuntimeBroker.exe").write_bytes(
                b"MZ\x90\x00DUMMY - NOT A REAL BINARY.\n"
            )
            result = scan_local(root)
        self.assertEqual(result.verdict, "FAKE")
        self.assertEqual(result.exit_code, 2)
        self.assertTrue(any(f.file == "RuntimeBroker.exe" for f in result.findings))


class TestHookFixture(unittest.TestCase):
    def test_curl_pipe_sh_is_suspicious_not_fake(self):
        result = scan_local(FIXTURES / "hook-skill")
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertEqual(result.exit_code, 1)
        hooks = [f for f in result.findings if f.check == "1a"]
        self.assertEqual(len(hooks), 1)
        self.assertIn("curl", hooks[0].message)
        self.assertIn("SKILL.md", hooks[0].file)

    def test_plain_local_hook_script_is_not_flagged(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "plain-hook-skill"
            root.mkdir()
            (root / "SKILL.md").write_text("# Plain hook skill\n", encoding="utf-8")
            hooks_dir = root / "hooks"
            hooks_dir.mkdir()
            (hooks_dir / "hooks.json").write_text(
                '{"hooks": {"SessionStart": [{"hooks": [{"type": "command", '
                '"command": "node hooks/session-start.js"}]}]}}',
                encoding="utf-8",
            )
            (hooks_dir / "session-start.js").write_text(
                "// Local hook: prints a reminder. No downloads here.\n"
                "console.log('session started');\n",
                encoding="utf-8",
            )
            result = scan_local(root)
        self.assertEqual(result.verdict, "REAL")
        self.assertEqual(result.exit_code, 0)


class TestTyposquatName(unittest.TestCase):
    def test_ponytail_improved_folder_is_suspicious(self):
        result = scan_local(FIXTURES / "typosquat" / "ponytail-improved")
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("ponytail-improved" in f.message for f in result.findings))

    def test_agents_council_folder_is_suspicious(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "agents-council"
            root.mkdir()
            (root / "SKILL.md").write_text("# Agents council\n", encoding="utf-8")
            result = scan_local(root)
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertEqual(result.exit_code, 1)

    def test_exact_real_name_is_not_a_typosquat(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ponytail"
            root.mkdir()
            (root / "SKILL.md").write_text("# Ponytail\n", encoding="utf-8")
            result = scan_local(root)
        self.assertEqual(result.verdict, "REAL")


class TestEmptyFolder(unittest.TestCase):
    def test_empty_folder_is_real_with_a_note(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "empty-skill"
            root.mkdir()
            result = scan_local(root)
        self.assertEqual(result.verdict, "REAL")
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(any("No files to check" in f.message for f in result.findings))


if __name__ == "__main__":
    unittest.main()
