"""Tests for the canonical registry: only verified entries ship."""

import unittest

from skill_fake_check.registry import (
    find_registry_entry_in,
    is_typosquat,
    levenshtein,
    load_registry,
)


class TestRegistryContents(unittest.TestCase):
    def test_registry_loads_with_verified_entries_only(self):
        registry = load_registry()
        entries = registry["entries"]
        self.assertGreaterEqual(len(entries), 10)
        for entry in entries:
            self.assertTrue(entry["owner"], entry)
            self.assertTrue(entry["repo"], entry)
            self.assertTrue(entry["skill"], entry)
            self.assertIn("note", entry)

    def test_expected_canonical_owners(self):
        registry = load_registry()
        cases = {
            ("obra", "superpowers"): "superpowers",
            ("DietrichGebert", "ponytail"): "ponytail",
            ("multica-ai", "andrej-karpathy-skills"): "andrej-karpathy-skills",
            ("affaan-m", "ECC"): "ecc",
            ("elementalsouls", "Claude-BugHunter"): "claude-bughunter",
            ("wshobson", "agents"): "agents",
            ("farion1231", "cc-switch"): "cc-switch",
            ("nextlevelbuilder", "ui-ux-pro-max-skill"): "ui-ux-pro-max",
            ("anthropics", "skills"): "skills",  # whole repo, no skill hint
        }
        for (owner, repo), skill in cases.items():
            entry = find_registry_entry_in(owner, repo, registry)
            self.assertIsNotNone(entry, f"missing {owner}/{repo}")
            self.assertEqual(entry["skill"], skill)

    def test_anthropics_subskill_hint(self):
        registry = load_registry()
        entry = find_registry_entry_in("anthropics", "skills", registry, skill_hint="pdf")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["skill"], "pdf")
        self.assertEqual(entry["owner"], "anthropics")

    def test_stranger_repo_named_skills_is_not_registered(self):
        registry = load_registry()
        self.assertIsNone(find_registry_entry_in("stranger", "skills", registry))

    def test_karpathy_alias_owner_accepted(self):
        from skill_fake_check.registry import canonical_owner

        registry = load_registry()
        entry = find_registry_entry_in(
            "multica-ai", "andrej-karpathy-skills", registry
        )
        self.assertTrue(canonical_owner(entry, "forrestchang"))
        self.assertFalse(canonical_owner(entry, "stranger"))


class TestTyposquat(unittest.TestCase):
    def test_levenshtein(self):
        self.assertEqual(levenshtein("ponytail", "ponytail"), 0)
        self.assertEqual(levenshtein("ponytail", "ponytai"), 1)
        self.assertEqual(levenshtein("kitten", "sitting"), 3)

    def test_added_word_is_typosquat(self):
        registry = load_registry()
        self.assertIsNotNone(is_typosquat("ponytail-pro", registry))
        self.assertIsNotNone(is_typosquat("superpowers-plus", registry))
        self.assertIsNotNone(is_typosquat("agents-council", registry))

    def test_near_miss_is_typosquat(self):
        registry = load_registry()
        self.assertIsNotNone(is_typosquat("ponytai", registry))

    def test_exact_names_are_not_typosquats(self):
        registry = load_registry()
        for name in ("ponytail", "superpowers", "ecc", "agents", "pdf", "xlsx",
                     "andrej-karpathy-skills", "claude-bughunter"):
            self.assertIsNone(is_typosquat(name, registry), name)

    def test_unrelated_name_is_not_typosquat(self):
        registry = load_registry()
        self.assertIsNone(is_typosquat("my-little-skill", registry))


if __name__ == "__main__":
    unittest.main()
