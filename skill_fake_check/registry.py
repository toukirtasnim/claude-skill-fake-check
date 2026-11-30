"""The built-in canonical registry of skill authors.

The registry is a data file (registry.json in this package), not code, so it
can be updated without a code change. Only entries verified against at least
one independent source are shipped; an unverified skill ships as absent,
never as a guess. No star counts are recorded (the spec forbids inventing
them and the GitHub API was rate-limited at build time).

Known fake-copy names come from the AIR Security TrojanPony report
(26 Nov 2026) via the scout report. Note that ``andrej-karpathy-skills``
is deliberately NOT in that list: it is the real repo name under
multica-ai, and a copy of it under a stranger's account is caught by the
owner-mismatch rule instead.
"""

from __future__ import annotations

import json
from pathlib import Path

__all__ = [
    "KNOWN_FAKE_NAMES",
    "find_registry_entry",
    "find_registry_entry_by_skill",
    "is_typosquat",
    "levenshtein",
    "load_registry",
]

_REGISTRY_PATH = Path(__file__).with_name("registry.json")

KNOWN_FAKE_NAMES = ("ponytail-improved", "agents-council")

# Words appended to a real skill name by fake copies.
TYPOSQUAT_SUFFIX_WORDS = (
    "improved",
    "pro",
    "plus",
    "official",
    "v2",
    "2",
    "x",
    "ai",
    "free",
    "new",
    "best",
    "premium",
    "ultimate",
    "2026",
)


def load_registry() -> dict:
    """Load registry.json (entries + known fake names)."""
    with _REGISTRY_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _entries(registry: dict) -> list:
    return registry.get("entries", [])


# The lookup functions below take the loaded registry explicitly so tests
# can pass a small fake registry without touching the shipped file.
def find_registry_entry_in(owner: str, repo: str, registry: dict, skill_hint: str | None = None) -> dict | None:
    owner = owner.lower()
    repo = repo.lower()
    matches = []
    for entry in _entries(registry):
        entry_repo = entry["repo"].lower()
        repo_names = {entry_repo} | {alias.lower() for alias in entry.get("repo_aliases", [])}
        if repo in repo_names or repo == entry["skill"].lower():
            matches.append(entry)
    if not matches:
        return None
    if skill_hint:
        hint = skill_hint.lower()
        for entry in matches:
            if entry["skill"].lower() == hint:
                return entry
        # A hint was given but no skill in this repo matches it: this repo
        # does not contain a registered skill by that name.
        return None
    if len(matches) == 1:
        return matches[0]
    # Several skills share this repo (anthropics/skills) and no hint was
    # given. Only treat the whole repo as registered when the owner is
    # the canonical owner — a stranger's repo merely named "skills" is
    # not a claim on Anthropics' repo.
    if owner == matches[0]["owner"].lower():
        first = dict(matches[0])
        first["skill"] = repo
        return first
    return None


def find_registry_entry_by_skill(skill_name: str, registry: dict) -> dict | None:
    """Find the canonical entry for a skill name (repo name counts too)."""
    name = skill_name.lower()
    for entry in _entries(registry):
        names = {entry["skill"].lower(), entry["repo"].lower()}
        names |= {alias.lower() for alias in entry.get("repo_aliases", [])}
        if name in names:
            return entry
    return None


def canonical_owner(entry: dict, owner: str) -> bool:
    """True when owner is the canonical owner or an accepted alias."""
    owner = owner.lower()
    owners = {entry["owner"].lower()} | {alias.lower() for alias in entry.get("owner_aliases", [])}
    return owner in owners


def levenshtein(a: str, b: str) -> int:
    """Plain edit distance (no dependencies)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[len(b)]


def is_typosquat(name: str, registry: dict) -> tuple[str, str] | None:
    """Check a skill/repo name against the registry.

    Returns (matched_skill, reason) or None. An exact registry name is
    never a typosquat; only near-misses and added-word variants are.
    """
    name = name.lower()
    if name in KNOWN_FAKE_NAMES:
        return name, "known fake-copy name from the TrojanPony report"
    candidates = []
    for entry in _entries(registry):
        candidates.extend([entry["skill"].lower(), entry["repo"].lower()])
    # Exact matches first: a real name must never be flagged because it
    # happens to sit near another registry name (e.g. xlsx vs pptx).
    if name in candidates:
        return None
    for candidate in candidates:
        if name.startswith(candidate + "-") or name.startswith(candidate + "_"):
            # Any added word after a real skill name is a typosquat
            # (spec: -improved, -pro, -plus, -official, ...).
            added = name[len(candidate) + 1 :]
            return candidate, f"real name '{candidate}' plus added word '{added}'"
        distance = levenshtein(name, candidate)
        if len(candidate) >= 6 and 0 < distance <= 2:
            return candidate, f"edit distance {distance} from '{candidate}'"
        if 4 <= len(candidate) < 6 and distance == 1:
            return candidate, f"edit distance 1 from '{candidate}'"
    return None


# Module-level registry, loaded once for the default lookup path.
_current_registry: dict = load_registry()


def find_registry_entry(owner: str, repo: str, skill_hint: str | None = None) -> dict | None:
    return find_registry_entry_in(owner, repo, _current_registry, skill_hint)
