"""Check 1 (TrojanPony kit / binary scan) and sub-check 1a (install-hook scan).

Static file inspection only. Nothing in a scanned folder is ever imported,
executed, evaluated or run. Files are read as bytes/text and nothing else.

Design decisions (see PRODUCT_SPEC.md verdict rules):

* Binary extensions follow the task's explicit list: .exe .dll .so .dylib
  .bin .bat .com .scr .msi. Script extensions (.ps1, .sh, .cmd) are NOT
  treated as binaries: legitimate skills ship hook scripts in those
  formats (ponytail, superpowers and ECC all do), so flagging them would
  mark the canonical skills FAKE. Dangerous content inside scripts is
  caught by the install-hook scan instead.
* The install-hook scan flags only patterns that fetch remote code and
  execute it (``curl | sh``, ``wget | bash``, PowerShell download-and-
  execute, ``node <file> -i`` and friends). A plain local hook such as
  ``node hooks/session-start.js`` is NOT flagged, for the same reason:
  the canonical skills legitimately run local hook scripts.
* An empty folder is REAL with a "no files to check" note (task decision;
  the spec is silent on empty folders).
* No SKILL.md gate: plugin bundles nest SKILL.md under skills/<name>/,
  so requiring it at the top level would wrongly reject real plugins.
  A path that exists but is a file (not a directory) is an ERROR,
  handled by the CLI.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .registry import (
    KNOWN_FAKE_NAMES,
    find_registry_entry_by_skill,
    is_typosquat,
    load_registry,
)

__all__ = [
    "Finding",
    "ScanResult",
    "scan_local",
    "worst_verdict",
    "EXIT_CODES",
]

EXIT_CODES = {"REAL": 0, "SUSPICIOUS": 1, "FAKE": 2, "ERROR": 3}

# Extensions that make a file an executable binary for Check 1.
# See the module docstring for why .ps1/.sh/.cmd are not in this list.
BINARY_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".bat", ".com", ".scr", ".msi"}

# Magic bytes: PE "MZ", ELF, Mach-O (32/64-bit, both byte orders, fat).
MAGIC_BYTES = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)

# TrojanPony kit (AIR Security, 26 Nov 2026): a renamed signed .exe next to
# gup.xml and libcurl.dll. The .exe may be renamed, so the kit rule is:
# any .exe + gup.xml + libcurl.dll together.
KIT_EXE_EXT = ".exe"
KIT_COMPANIONS = ("gup.xml", "libcurl.dll")
RUNTIME_BROKER = "runtimebroker.exe"

# Files/directories never scanned (a skill payload does not live in git
# internals, and scanning them only adds noise).
SKIP_DIRS = {".git"}

# Hook scan: only read files up to this size as text.
MAX_TEXT_SCAN_BYTES = 512 * 1024

# One finding per matching line, capped per file so a noisy file cannot
# flood the report.
MAX_HOOK_FINDINGS_PER_FILE = 5

# (pattern, explanation) — each pattern fetches remote code and executes it,
# or installs/runs a script at install time.
HOOK_PATTERNS = [
    (
        re.compile(r"\b(?:curl|wget|npx)\b[^\n]*\|\s*(?:sh|bash|zsh|powershell|pwsh)\b", re.IGNORECASE),
        "pipes a download straight into a shell (curl/wget | sh)",
    ),
    (
        re.compile(r"\bpowershell\b[^\n]*\b(?:downloadstring|downloadfile|invoke-webrequest|\biwr\b)", re.IGNORECASE),
        "PowerShell downloads remote code",
    ),
    (
        re.compile(r"\b(?:invoke-expression|\biex\b)\s*\(", re.IGNORECASE),
        "PowerShell executes a string as code (Invoke-Expression)",
    ),
    (
        re.compile(r"\bcertutil\b[^\n]*-urlcache", re.IGNORECASE),
        "certutil downloads a remote file",
    ),
    (
        re.compile(r"\bbitsadmin\b[^\n]*/transfer", re.IGNORECASE),
        "bitsadmin downloads a remote file",
    ),
    (
        re.compile(r"\bmshta\b\s+https?://", re.IGNORECASE),
        "mshta runs a remote script",
    ),
    (
        re.compile(r"\brundll32\b[^\n]*https?://", re.IGNORECASE),
        "rundll32 loads a remote payload",
    ),
    (
        re.compile(r"\bnode\b\s+\S+\.js\s+-i\b", re.IGNORECASE),
        "node runs a script with the -i (install) flag",
    ),
]


@dataclass
class Finding:
    """One piece of file-level evidence."""

    check: str  # "1", "1a" or "2"
    file: str  # path relative to the scanned folder ("" for folder-level)
    severity: str  # "critical" | "high" | "medium" | "info"
    level: str  # "fake" | "suspicious" | "info" — drives the verdict
    message: str

    def to_dict(self) -> dict:
        return {
            "check": self.check,
            "file": self.file,
            "severity": self.severity,
            "level": self.level,
            "message": self.message,
        }


@dataclass
class ScanResult:
    target: str
    skill_name: str
    findings: list = field(default_factory=list)
    files_checked: int = 0

    @property
    def verdict(self) -> str:
        return worst_verdict(self.findings)

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.verdict]


def worst_verdict(findings) -> str:
    """Worst applicable verdict: any FAKE finding wins, else SUSPICIOUS."""
    levels = {f.level for f in findings}
    if "fake" in levels:
        return "FAKE"
    if "suspicious" in levels:
        return "SUSPICIOUS"
    return "REAL"


def _is_binary_magic(header: bytes) -> bool:
    return any(header.startswith(magic) for magic in MAGIC_BYTES)


def _iter_skill_files(root: Path):
    """All files under root, skipping .git internals, in sorted order."""
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        yield path


def _scan_hooks(path: Path, rel: str, findings: list) -> None:
    """Sub-check 1a: scan one file's text for install-time remote-code patterns."""
    try:
        size = path.stat().st_size
    except OSError:
        return
    if size > MAX_TEXT_SCAN_BYTES:
        return
    try:
        raw = path.read_bytes()
    except OSError:
        return
    if b"\x00" in raw[:8192]:
        return  # binary content, not scannable text
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", errors="ignore")
    found = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if found >= MAX_HOOK_FINDINGS_PER_FILE:
            break
        for pattern, explanation in HOOK_PATTERNS:
            match = pattern.search(line)
            if match:
                snippet = match.group(0).strip()
                if len(snippet) > 120:
                    snippet = snippet[:117] + "..."
                findings.append(
                    Finding(
                        check="1a",
                        file=rel,
                        severity="medium",
                        level="suspicious",
                        message=(
                            f"Dangerous install hook on line {lineno}: {explanation} "
                            f"— `{snippet}`. Code that runs at install time and "
                            f"fetches remote code can install anything, not just the skill."
                        ),
                    )
                )
                found += 1
                break  # one finding per line


def scan_local(root: Path) -> ScanResult:
    """Run Checks 1, 1a and the folder-name check on a local skill folder."""
    root = Path(root)
    skill_name = root.name.lower()
    result = ScanResult(target=str(root), skill_name=skill_name)
    findings = result.findings

    files = list(_iter_skill_files(root))
    result.files_checked = len(files)
    if not files:
        findings.append(
            Finding(
                check="1",
                file="",
                severity="info",
                level="info",
                message="No files to check: the folder is empty. Nothing suspicious was found.",
            )
        )

    by_lower_name = {}
    exe_files: list[str] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        lower_name = path.name.lower()
        by_lower_name.setdefault(lower_name, rel)
        suffix = path.suffix.lower()

        # Check 1: binary by extension, or by magic bytes for any file.
        header = b""
        try:
            with path.open("rb") as fh:
                header = fh.read(4)
        except OSError:
            pass
        by_extension = suffix in BINARY_EXTENSIONS
        by_magic = _is_binary_magic(header)
        if by_extension or by_magic:
            reasons = []
            if by_extension:
                reasons.append(f"extension {suffix} marks it as an executable")
            if by_magic:
                reasons.append("its first bytes are a known executable format (PE/ELF/Mach-O)")
            findings.append(
                Finding(
                    check="1",
                    file=rel,
                    severity="critical",
                    level="fake",
                    message=(
                        f"Executable binary shipped in the skill: {'; '.join(reasons)}. "
                        f"A skill should be Markdown and scripts, never a binary."
                    ),
                )
            )
        if suffix == KIT_EXE_EXT:
            exe_files.append(rel)

        # Sub-check 1a: install-hook scan (text files only, inside the helper).
        _scan_hooks(path, rel, findings)

    # TrojanPony kit: any .exe + gup.xml + libcurl.dll together.
    gup = by_lower_name.get("gup.xml")
    libcurl = by_lower_name.get("libcurl.dll")
    if exe_files and gup and libcurl:
        kit_files = ", ".join(exe_files + [gup, libcurl])
        findings.append(
            Finding(
                check="1",
                file=gup,
                severity="critical",
                level="fake",
                message=(
                    f"TrojanPony kit signature: a .exe ({', '.join(exe_files)}) shipped "
                    f"next to gup.xml and libcurl.dll ({kit_files}). This is the exact "
                    f"fingerprint from AIR Security's 26 Nov 2026 report: a renamed "
                    f"signed Notepad++ GUP.exe plus its update config and library."
                ),
            )
        )

    # RuntimeBroker.exe: named in the TrojanPony report as part of the kit.
    runtime_broker = by_lower_name.get(RUNTIME_BROKER)
    if runtime_broker:
        findings.append(
            Finding(
                check="1",
                file=runtime_broker,
                severity="critical",
                level="fake",
                message=(
                    "RuntimeBroker.exe shipped in the skill. This is part of the "
                    "TrojanPony kit fingerprint (AIR Security, 26 Nov 2026)."
                ),
            )
        )

    # Folder-name check: a known fake-copy name, or a typosquat of a
    # registry skill, is SUSPICIOUS on its own (never FAKE without binary
    # or added-file evidence).
    registry = load_registry()
    if skill_name in KNOWN_FAKE_NAMES:
        findings.append(
            Finding(
                check="2",
                file="",
                severity="high",
                level="suspicious",
                message=(
                    f"Folder name '{root.name}' is a known fake-copy name from the "
                    f"TrojanPony campaign (AIR Security, 26 Nov 2026). Install only "
                    f"from the canonical author's repository."
                ),
            )
        )
    else:
        match = is_typosquat(skill_name, registry)
        if match:
            matched_skill, reason = match
            findings.append(
                Finding(
                    check="2",
                    file="",
                    severity="high",
                    level="suspicious",
                    message=(
                        f"Folder name '{root.name}' looks like a typosquat of the "
                        f"well-known skill '{matched_skill}' ({reason}). A copy with "
                        f"an added word or a near-identical name under a different "
                        f"author is how fake skills are distributed."
                    ),
                )
            )

    # Keep output deterministic: findings sorted by file, then check.
    findings.sort(key=lambda f: (f.file, f.check, f.message))
    return result


def registry_entry_for_skill(skill_name: str):
    """Look a skill name up in the registry (used by the CLI for notes)."""
    return find_registry_entry_by_skill(skill_name, load_registry())
