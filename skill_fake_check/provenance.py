"""Check 2 — provenance / fake-copy check for a GitHub URL.

Uses the public GitHub API via stdlib ``urllib`` only, unauthenticated, no
token. Read-only: repo metadata + the file tree. No clone, no download of
file contents, no execution.

For a URL target, Check 1 runs on the file list only (binaries by
extension): the spec's out-of-scope rule is "API file-list only for URL
checks", so contents are never fetched and the install-hook content scan
is a local-check capability. The report says so explicitly.

API failure policy (resolving the spec's two statements: exit 3 for an
unreachable API, verdict S4 for uncheckable provenance of a well-known
skill): when the API cannot be reached, a target that claims a well-known
skill name is SUSPICIOUS with an explicit "provenance unavailable"
finding (S4); a target with no well-known name cannot be judged at all,
so that is an ERROR (exit 3).
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .registry import (
    canonical_owner,
    find_registry_entry,
    is_typosquat,
    load_registry,
)
from .scanner import BINARY_EXTENSIONS, Finding, worst_verdict

__all__ = ["ProvenanceError", "ProvenanceResult", "check_url", "parse_github_url"]

GITHUB_API = "https://api.github.com"
USER_AGENT = "skill-fake-check/1.0 (https://github.com/toukirtasnim/claude-skill-fake-check)"
TIMEOUT_SECONDS = 15

# https://github.com/<owner>/<repo>[.git][/][tree|blob/<branch>/<subpath>]
GITHUB_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/"
    r"(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)"
    r"(?:\.git)?"
    r"(?:/(?P<kind>tree|blob)/(?P<branch>[^/]+)(?P<subpath>/.*)?)?"
    r"/?$"
)

# Added files that make a wrong-author copy FAKE (rule F2): a binary, or an
# install script / hook config the upstream never had.
INSTALL_SCRIPT_NAMES = {
    "install.sh",
    "install.ps1",
    "install.bat",
    "install.cmd",
    "setup.sh",
    "setup.ps1",
    "hooks.json",
    ".claude-plugin/plugin.json",
}


class ProvenanceError(Exception):
    """The GitHub API call could not be completed."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind  # "network" | "rate_limited" | "not_found" | "http"
        self.message = message


@dataclass
class ProvenanceResult:
    target: str
    findings: list = field(default_factory=list)
    provenance: dict = field(default_factory=dict)
    checks_run: list = field(default_factory=lambda: ["1", "2"])
    error: str | None = None

    @property
    def verdict(self) -> str:
        return worst_verdict(self.findings)

    @property
    def exit_code(self) -> int:
        from .scanner import EXIT_CODES

        return EXIT_CODES["ERROR" if self.error else self.verdict]


def parse_github_url(url: str) -> tuple[str, str, str] | None:
    """Parse a GitHub repo URL into (owner, repo, subpath)."""
    match = GITHUB_URL_RE.match(url.strip())
    if not match:
        return None
    owner = match.group("owner")
    repo = match.group("repo")
    subpath = (match.group("subpath") or "").strip("/")
    return owner, repo, subpath


def github_api_get(path: str) -> dict:
    """One read-only GitHub API GET. Raises ProvenanceError on any failure."""
    url = f"{GITHUB_API}{path}"
    request = urllib.request.Request(
        url, headers={"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ProvenanceError("not_found", f"GitHub returned 404 for {path}: repo not found.") from exc
        if exc.code == 403:
            raise ProvenanceError(
                "rate_limited",
                "GitHub API returned 403 (usually the unauthenticated rate limit). "
                "Provenance could not be checked; try again later.",
            ) from exc
        raise ProvenanceError("http", f"GitHub API returned HTTP {exc.code} for {path}.") from exc
    except urllib.error.URLError as exc:
        raise ProvenanceError("network", f"Could not reach the GitHub API ({exc.reason}).") from exc
    except (OSError, ValueError) as exc:
        raise ProvenanceError("network", f"Could not read the GitHub API response ({exc}).") from exc


def _tree_paths(tree_payload: dict) -> list[str]:
    paths = []
    for item in tree_payload.get("tree", []):
        if item.get("type") == "blob":
            paths.append(item["path"])
    return sorted(paths)


def _is_binary_path(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in BINARY_EXTENSIONS


def _is_install_script_path(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    if name in INSTALL_SCRIPT_NAMES:
        return True
    parts = PurePosixPath(path).parts
    return "hooks" in [p.lower() for p in parts[:-1]] and name.endswith(".json")


def check_url(url: str, fetcher=github_api_get) -> ProvenanceResult:
    """Run Checks 1 (file list) + 2 (provenance) for a GitHub URL."""
    parsed = parse_github_url(url)
    result = ProvenanceResult(target=url)
    if parsed is None:
        result.error = f"Not a GitHub repository URL: {url}"
        return result
    owner, repo, subpath = parsed
    registry = load_registry()
    # The skill hint only applies when the URL points at a skill inside a
    # bigger repo (e.g. skills/pdf inside anthropics/skills). Without a
    # subpath there is no hint.
    skill_hint = PurePosixPath(subpath).name.lower() if subpath else None
    entry = find_registry_entry(owner, repo, skill_hint=skill_hint)

    provenance: dict = {
        "checked": False,
        "available": False,
        "owner": owner,
        "repo": repo,
        "subpath": subpath or None,
        "canonical_owner": entry["owner"] if entry else None,
        "canonical_repo": f"{entry['owner']}/{entry['repo']}" if entry else None,
        "registry_skill": entry["skill"] if entry else None,
        "is_fork": None,
        "owner_matches_canonical": None,
        "typosquat": False,
        "added_files": [],
        "added_binaries": [],
        "added_install_scripts": [],
        "note": "",
    }
    result.provenance = provenance

    # Name-level signals need no network: known fake names and typosquats.
    name_for_check = repo.lower()
    typosquat = is_typosquat(name_for_check, registry)
    if typosquat:
        matched_skill, reason = typosquat
        provenance["typosquat"] = True
        result.findings.append(
            Finding(
                check="2",
                file="",
                severity="high",
                level="suspicious",
                message=(
                    f"Repo name '{repo}' looks like a typosquat of the well-known "
                    f"skill '{matched_skill}' ({reason})."
                ),
            )
        )

    try:
        meta = fetcher(f"/repos/{owner}/{repo}")
        default_branch = meta.get("default_branch") or "main"
        is_fork = bool(meta.get("fork"))
        provenance["checked"] = True
        provenance["available"] = True
        provenance["is_fork"] = is_fork

        target_tree = _tree_paths(fetcher(f"/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1"))
    except ProvenanceError as exc:
        provenance["note"] = f"Provenance unavailable: {exc.message}"
        well_known = entry is not None or typosquat is not None
        if well_known:
            # S4: uncheckable provenance + a well-known name = SUSPICIOUS.
            result.findings.append(
                Finding(
                    check="2",
                    file="",
                    severity="high",
                    level="suspicious",
                    message=(
                        f"Provenance could not be checked ({exc.message}) and this "
                        f"repo claims the well-known skill name '{repo}'. Do not "
                        f"install it until provenance can be verified."
                    ),
                )
            )
            return result
        result.error = f"GitHub API unreachable for a URL check: {exc.message}"
        return result

    # Scope Check 1 to the subpath when the URL points inside a repo.
    if subpath:
        scope = [p for p in target_tree if p == subpath or p.startswith(subpath.rstrip("/") + "/")]
        scope_prefix = subpath.rstrip("/") + "/"
    else:
        scope = list(target_tree)
        scope_prefix = ""

    # Check 1 on the file list: binaries by extension (no content fetch).
    for path in scope:
        if _is_binary_path(path):
            result.findings.append(
                Finding(
                    check="1",
                    file=path,
                    severity="critical",
                    level="fake",
                    message=(
                        f"Executable binary shipped in the repo ({PurePosixPath(path).suffix} file). "
                        f"A skill should be Markdown and scripts, never a binary. "
                        f"(Detected from the file list; contents are never downloaded.)"
                    ),
                )
            )

    # Check 2: fork, owner match, upstream diff.
    if entry is not None:
        owner_ok = canonical_owner(entry, owner)
        provenance["owner_matches_canonical"] = owner_ok
        if is_fork:
            result.findings.append(
                Finding(
                    check="2",
                    file="",
                    severity="high",
                    level="suspicious",
                    message=(
                        f"This repo is a fork of {owner}/{repo}. Forks of a canonical "
                        f"skill can be legitimate, so a fork alone is SUSPICIOUS, not FAKE."
                    ),
                )
            )
        if not owner_ok:
            result.findings.append(
                Finding(
                    check="2",
                    file="",
                    severity="high",
                    level="suspicious",
                    message=(
                        f"Owner '{owner}' does not match the canonical author "
                        f"'{entry['owner']}' for the skill '{entry['skill']}' "
                        f"(canonical repo: {entry['owner']}/{entry['repo']})."
                    ),
                )
            )
        # Upstream diff, only when the target is not the canonical repo.
        if not owner_ok or is_fork:
            try:
                canonical_meta = fetcher(f"/repos/{entry['owner']}/{entry['repo']}")
                canonical_branch = canonical_meta.get("default_branch") or "main"
                canonical_tree = set(
                    _tree_paths(
                        fetcher(
                            f"/repos/{entry['owner']}/{entry['repo']}/git/trees/{canonical_branch}?recursive=1"
                        )
                    )
                )
            except ProvenanceError as exc:
                provenance["note"] = f"Upstream tree unavailable: {exc.message}"
                canonical_tree = None
            if canonical_tree is not None:
                if scope_prefix:
                    canonical_scoped = {
                        p[len(scope_prefix):] for p in canonical_tree if p.startswith(scope_prefix)
                    }
                    target_scoped = {p[len(scope_prefix):] for p in scope}
                    added = sorted(target_scoped - canonical_scoped)
                else:
                    added = sorted(set(target_tree) - canonical_tree)
                added_binaries = [p for p in added if _is_binary_path(p)]
                added_scripts = [p for p in added if _is_install_script_path(p)]
                provenance["added_files"] = added
                provenance["added_binaries"] = added_binaries
                provenance["added_install_scripts"] = added_scripts
                wrong_author = (not owner_ok) or typosquat is not None
                if added_binaries or added_scripts:
                    if wrong_author:
                        # F2: wrong author/typosquat + added binary/script.
                        for path in added_binaries + added_scripts:
                            result.findings.append(
                                Finding(
                                    check="2",
                                    file=path,
                                    severity="critical",
                                    level="fake",
                                    message=(
                                        f"File '{path}' was added by this copy and does not "
                                        f"exist upstream ({entry['owner']}/{entry['repo']}). "
                                        f"Added files vs upstream: {', '.join(added)}. "
                                        f"A wrong-author copy that adds a binary or install "
                                        f"script is FAKE."
                                    ),
                                )
                            )
                    else:
                        result.findings.append(
                            Finding(
                                check="2",
                                file="",
                                severity="medium",
                                level="suspicious",
                                message=(
                                    f"Added files vs upstream ({len(added_binaries + added_scripts)} "
                                    f"binary/install files): {', '.join(added_binaries + added_scripts)}. "
                                    f"The owner matches, so this is unexplained, not proof of a fake."
                                ),
                            )
                        )
                elif added:
                    # S3: unexplained non-binary additions.
                    shown = ", ".join(added[:5])
                    if len(added) > 5:
                        shown += f", and {len(added) - 5} more"
                    result.findings.append(
                        Finding(
                            check="2",
                            file="",
                            severity="medium",
                            level="suspicious",
                            message=(
                                f"Added files vs upstream ({len(added)}): {shown}. "
                                f"Unexplained additions could be legitimate, so this is "
                                f"SUSPICIOUS, not FAKE."
                            ),
                        )
                    )
    else:
        provenance["note"] = (
            "Repo is not in the canonical registry, so there is no canonical "
            "author to compare against. The verdict rests on the file list "
            "and the name check above."
        )

    if result.verdict == "REAL" and entry is not None and provenance.get("owner_matches_canonical"):
        provenance["note"] = (
            f"Provenance matches: owner is the canonical author "
            f"({entry['owner']}) and the file list matches upstream."
        )
    return result
