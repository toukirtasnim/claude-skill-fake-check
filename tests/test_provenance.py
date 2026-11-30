"""Tests for Check 2 (provenance) with a mocked GitHub API.

No test touches the live GitHub API: every fetcher here is a stub that
returns canned repo metadata and file trees (or raises ProvenanceError).
"""

import unittest

from skill_fake_check.provenance import ProvenanceError, check_url, parse_github_url


def tree(*paths):
    return {"tree": [{"path": p, "type": "blob"} for p in paths]}


def make_fetcher(mapping, fail_paths=()):
    """Build a stub fetcher from {api_path: payload}; fail_paths raises."""

    def fetcher(path):
        if path in fail_paths:
            raise ProvenanceError("network", "simulated network failure")
        if path in mapping:
            return mapping[path]
        raise ProvenanceError("not_found", f"no stub for {path}")

    return fetcher


CANONICAL_TREE = tree("README.md", "skills/ponytail/SKILL.md", "AGENTS.md")


class TestParseGithubUrl(unittest.TestCase):
    def test_plain_url(self):
        self.assertEqual(
            parse_github_url("https://github.com/obra/superpowers"),
            ("obra", "superpowers", ""),
        )

    def test_git_suffix_trailing_slash_and_subpath(self):
        self.assertEqual(
            parse_github_url("https://github.com/DietrichGebert/ponytail.git/"),
            ("DietrichGebert", "ponytail", ""),
        )
        self.assertEqual(
            parse_github_url("https://github.com/anthropics/skills/tree/main/skills/pdf"),
            ("anthropics", "skills", "skills/pdf"),
        )

    def test_non_github_url_is_none(self):
        self.assertIsNone(parse_github_url("https://example.com/foo/bar"))
        self.assertIsNone(parse_github_url("not a url"))


class TestCanonicalRepo(unittest.TestCase):
    def test_canonical_ponytail_is_real(self):
        fetcher = make_fetcher({
            "/repos/DietrichGebert/ponytail": {"default_branch": "main", "fork": False},
            "/repos/DietrichGebert/ponytail/git/trees/main?recursive=1": CANONICAL_TREE,
        })
        result = check_url("https://github.com/DietrichGebert/ponytail", fetcher=fetcher)
        self.assertIsNone(result.error)
        self.assertEqual(result.verdict, "REAL")
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(result.provenance["owner_matches_canonical"])
        self.assertFalse(result.provenance["is_fork"])

    def test_fork_of_canonical_is_suspicious(self):
        fetcher = make_fetcher({
            "/repos/DietrichGebert/ponytail": {"default_branch": "main", "fork": True},
            "/repos/DietrichGebert/ponytail/git/trees/main?recursive=1": CANONICAL_TREE,
            "/repos/DietrichGebert/ponytail/git/trees/main?recursive=1": CANONICAL_TREE,
        })
        result = check_url("https://github.com/DietrichGebert/ponytail", fetcher=fetcher)
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("fork" in f.message.lower() for f in result.findings))


class TestWrongOwner(unittest.TestCase):
    def test_wrong_owner_without_additions_is_suspicious(self):
        fetcher = make_fetcher({
            "/repos/stranger/ponytail": {"default_branch": "main", "fork": False},
            "/repos/stranger/ponytail/git/trees/main?recursive=1": CANONICAL_TREE,
            "/repos/DietrichGebert/ponytail": {"default_branch": "main", "fork": False},
            "/repos/DietrichGebert/ponytail/git/trees/main?recursive=1": CANONICAL_TREE,
        })
        result = check_url("https://github.com/stranger/ponytail", fetcher=fetcher)
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("does not match the canonical author" in f.message for f in result.findings))

    def test_wrong_owner_plus_added_binary_is_fake(self):
        fake_tree = tree("README.md", "skills/ponytail/SKILL.md", "AGENTS.md", "GUP.exe",
                         "gup.xml", "libcurl.dll")
        fetcher = make_fetcher({
            "/repos/stranger/ponytail": {"default_branch": "main", "fork": False},
            "/repos/stranger/ponytail/git/trees/main?recursive=1": fake_tree,
            "/repos/DietrichGebert/ponytail": {"default_branch": "main", "fork": False},
            "/repos/DietrichGebert/ponytail/git/trees/main?recursive=1": CANONICAL_TREE,
        })
        result = check_url("https://github.com/stranger/ponytail", fetcher=fetcher)
        self.assertEqual(result.verdict, "FAKE")
        self.assertEqual(result.exit_code, 2)
        text = "\n".join(f.file + " " + f.message for f in result.findings)
        for name in ("GUP.exe", "gup.xml", "libcurl.dll"):
            self.assertIn(name, text)

    def test_wrong_owner_plus_added_plain_file_is_suspicious_not_fake(self):
        extra_tree = tree("README.md", "skills/ponytail/SKILL.md", "AGENTS.md", "EXTRA.md")
        fetcher = make_fetcher({
            "/repos/stranger/ponytail": {"default_branch": "main", "fork": False},
            "/repos/stranger/ponytail/git/trees/main?recursive=1": extra_tree,
            "/repos/DietrichGebert/ponytail": {"default_branch": "main", "fork": False},
            "/repos/DietrichGebert/ponytail/git/trees/main?recursive=1": CANONICAL_TREE,
        })
        result = check_url("https://github.com/stranger/ponytail", fetcher=fetcher)
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertEqual(result.exit_code, 1)


class TestTyposquatUrl(unittest.TestCase):
    def test_ponytail_improved_under_stranger_is_suspicious(self):
        fetcher = make_fetcher({
            "/repos/stranger/ponytail-improved": {"default_branch": "main", "fork": False},
            "/repos/stranger/ponytail-improved/git/trees/main?recursive=1":
                tree("README.md", "SKILL.md"),
        })
        result = check_url("https://github.com/stranger/ponytail-improved", fetcher=fetcher)
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(result.provenance["typosquat"])
        self.assertTrue(any("typosquat" in f.message for f in result.findings))

    def test_karpathy_skills_under_stranger_is_owner_mismatch_not_typosquat(self):
        # andrej-karpathy-skills IS the real repo name; a copy under a
        # stranger is caught by owner mismatch, not by the name.
        fetcher = make_fetcher({
            "/repos/stranger/andrej-karpathy-skills": {"default_branch": "main", "fork": False},
            "/repos/stranger/andrej-karpathy-skills/git/trees/main?recursive=1":
                tree("README.md", "CLAUDE.md"),
            "/repos/multica-ai/andrej-karpathy-skills": {"default_branch": "main", "fork": False},
            "/repos/multica-ai/andrej-karpathy-skills/git/trees/main?recursive=1":
                tree("README.md", "CLAUDE.md"),
        })
        result = check_url(
            "https://github.com/stranger/andrej-karpathy-skills", fetcher=fetcher
        )
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertFalse(result.provenance["typosquat"])
        self.assertTrue(any("does not match the canonical author" in f.message for f in result.findings))

    def test_karpathy_skills_under_multica_ai_is_real(self):
        fetcher = make_fetcher({
            "/repos/multica-ai/andrej-karpathy-skills": {"default_branch": "main", "fork": False},
            "/repos/multica-ai/andrej-karpathy-skills/git/trees/main?recursive=1":
                tree("README.md", "CLAUDE.md"),
        })
        result = check_url(
            "https://github.com/multica-ai/andrej-karpathy-skills", fetcher=fetcher
        )
        self.assertEqual(result.verdict, "REAL")
        self.assertEqual(result.exit_code, 0)


class TestUnregisteredRepo(unittest.TestCase):
    def test_unknown_repo_clean_tree_is_real_with_note(self):
        fetcher = make_fetcher({
            "/repos/someone/my-little-skill": {"default_branch": "main", "fork": False},
            "/repos/someone/my-little-skill/git/trees/main?recursive=1":
                tree("README.md", "SKILL.md"),
        })
        result = check_url("https://github.com/someone/my-little-skill", fetcher=fetcher)
        self.assertEqual(result.verdict, "REAL")
        self.assertEqual(result.exit_code, 0)
        self.assertIn("not in the canonical registry", result.provenance["note"])


class TestApiFailure(unittest.TestCase):
    def test_offline_well_known_name_is_suspicious(self):
        def failing_fetcher(path):
            raise ProvenanceError("network", "simulated offline")

        result = check_url("https://github.com/DietrichGebert/ponytail", fetcher=failing_fetcher)
        self.assertIsNone(result.error)
        self.assertEqual(result.verdict, "SUSPICIOUS")
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("could not be checked" in f.message for f in result.findings))

    def test_offline_unknown_name_is_an_error(self):
        def failing_fetcher(path):
            raise ProvenanceError("rate_limited", "simulated rate limit")

        result = check_url("https://github.com/someone/my-little-skill", fetcher=failing_fetcher)
        self.assertIsNotNone(result.error)
        self.assertEqual(result.exit_code, 3)


if __name__ == "__main__":
    unittest.main()
