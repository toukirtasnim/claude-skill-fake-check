"""Command line interface.

Exact surface (PRODUCT_SPEC.md):

    skill-fake-check check <path-or-url> [--json]
    skill-fake-check check --installed [--json]
    skill-fake-check --help

Exit codes: 0 REAL / 1 SUSPICIOUS / 2 FAKE / 3 ERROR.

Argument parsing is hand-rolled (not argparse): argparse exits 2 on a
usage error, and 2 already means FAKE here, so a usage error must exit 3.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import __version__
from .provenance import ProvenanceResult, check_url, parse_github_url
from .scanner import EXIT_CODES, Finding, scan_local, worst_verdict

__all__ = ["main"]

USAGE = """skill-fake-check — check if a Claude Code skill is fake before you install it.

Usage:
  skill-fake-check check <path-or-url> [--json]
  skill-fake-check check --installed [--json]
  skill-fake-check --help

  <path-or-url>  a local skill folder, or a GitHub repo URL
                 (https://github.com/<owner>/<repo>)
  --installed    sweep ~/.claude/skills and ~/.claude/plugins
  --json         machine-readable JSON on stdout instead of the report

Exit codes: 0 REAL, 1 SUSPICIOUS, 2 FAKE, 3 ERROR (check could not run).
"""

# Verdict line shown in the human report for a clean local folder.
LOCAL_REAL_NOTE = "REAL (local, no provenance claim)"


def _print_error(message: str) -> None:
    print(f"skill-fake-check: error: {message}", file=sys.stderr)


def _is_url(target: str) -> bool:
    return target.startswith(("http://", "https://"))


def _summarise(verdict: str, findings: list) -> str:
    counts = {"fake": 0, "suspicious": 0, "info": 0}
    for finding in findings:
        counts[finding.level] = counts.get(finding.level, 0) + 1
    parts = []
    if counts["fake"]:
        parts.append(f"{counts['fake']} fake-level finding(s)")
    if counts["suspicious"]:
        parts.append(f"{counts['suspicious']} suspicious finding(s)")
    if not parts:
        return "No suspicious findings."
    return "Found " + ", ".join(parts) + "."


def _human_report(target: str, verdict: str, exit_code: int, findings: list,
                  checks_run: list, note: str = "") -> str:
    lines = [
        f"skill-fake-check {__version__} — {target}",
        f"Verdict: {verdict} (exit {exit_code})",
        f"Checks run: {', '.join(checks_run)}",
    ]
    if note:
        lines.append(f"Note: {note}")
    if findings:
        lines.append("Findings:")
        for finding in findings:
            location = finding.file if finding.file else "(folder/repo name)"
            lines.append(f"  [{finding.check}] {finding.severity.upper()} {location}")
            lines.append(f"      {finding.message}")
    lines.append(_summarise(verdict, findings))
    return "\n".join(lines)


def _json_report(payload: dict) -> str:
    return json.dumps(payload, indent=2)


def _base_payload(target: str, verdict: str, exit_code: int, findings: list,
                  checks_run: list) -> dict:
    return {
        "tool": "skill-fake-check",
        "version": __version__,
        "target": target,
        "verdict": verdict,
        "exit_code": exit_code,
        "checks_run": checks_run,
        "findings": [f.to_dict() for f in findings],
    }


def _check_local(path_str: str, as_json: bool) -> int:
    path = Path(path_str).expanduser()
    if not path.exists():
        message = f"Path does not exist: {path_str}"
        if as_json:
            print(_json_report({
                **_base_payload(path_str, "ERROR", 3, [], ["1", "1a"]),
                "error": message, "provenance": None,
            }))
        else:
            _print_error(message)
        return 3
    if not path.is_dir():
        message = f"Not a directory: {path_str}"
        if as_json:
            print(_json_report({
                **_base_payload(path_str, "ERROR", 3, [], ["1", "1a"]),
                "error": message, "provenance": None,
            }))
        else:
            _print_error(message)
        return 3

    result = scan_local(path)
    checks_run = ["1", "1a", "2"]
    provenance = {
        "checked": False,
        "available": False,
        "note": (
            "Local folder — no URL provenance claim. Judged on contents only; "
            "provenance was not verified."
            if result.verdict != "REAL"
            else "Local folder — no URL provenance claim. " + LOCAL_REAL_NOTE + "."
        ),
    }
    if as_json:
        print(_json_report({
            **_base_payload(str(path), result.verdict, result.exit_code, result.findings, checks_run),
            "provenance": provenance,
            "files_checked": result.files_checked,
            "summary": _summarise(result.verdict, result.findings),
        }))
    else:
        print(_human_report(str(path), result.verdict, result.exit_code,
                            result.findings, checks_run, note=provenance["note"]))
    return result.exit_code


def _check_url(url: str, as_json: bool) -> int:
    result: ProvenanceResult = check_url(url)
    if result.error:
        if as_json:
            print(_json_report({
                **_base_payload(url, "ERROR", 3, result.findings, ["1", "2"]),
                "error": result.error,
                "provenance": result.provenance or None,
            }))
        else:
            _print_error(result.error)
        return 3
    checks_run = result.checks_run
    note = result.provenance.get("note", "")
    if result.verdict == "REAL" and not result.provenance.get("note"):
        note = "Provenance matches the canonical author and the file list matches upstream."
    if as_json:
        print(_json_report({
            **_base_payload(url, result.verdict, result.exit_code, result.findings, checks_run),
            "provenance": result.provenance,
            "summary": _summarise(result.verdict, result.findings),
        }))
    else:
        print(_human_report(url, result.verdict, result.exit_code,
                            result.findings, checks_run, note=note))
    return result.exit_code


def _check_installed(as_json: bool, home: Path | None = None) -> int:
    home = home or Path.home()
    roots = [home / ".claude" / "skills", home / ".claude" / "plugins"]
    results: list[dict] = []
    all_findings: list[Finding] = []
    for root in roots:
        if not root.is_dir():
            continue
        for skill_dir in sorted(p for p in root.iterdir() if p.is_dir()):
            scan = scan_local(skill_dir)
            all_findings.extend(scan.findings)
            results.append({
                "skill": skill_dir.name,
                "path": str(skill_dir),
                "verdict": scan.verdict,
                "exit_code": scan.exit_code,
                "files_checked": scan.files_checked,
                "findings": [f.to_dict() for f in scan.findings],
            })

    verdict = worst_verdict(all_findings) if results else "REAL"
    exit_code = EXIT_CODES[verdict]
    if as_json:
        print(_json_report({
            "tool": "skill-fake-check",
            "version": __version__,
            "target": "--installed",
            "verdict": verdict,
            "exit_code": exit_code,
            "checks_run": ["1", "1a", "2"],
            "findings": [f.to_dict() for f in all_findings],
            "results": results,
            "summary": (
                f"{len(results)} skill(s) checked, worst verdict {verdict}."
                if results else "No skills installed."
            ),
        }))
    else:
        lines = [
            f"skill-fake-check {__version__} — installed skills in {home}/.claude",
            f"Verdict: {verdict} (exit {exit_code})",
            "Checks run: 1, 1a, 2",
        ]
        if not results:
            lines.append("No skills installed.")
        else:
            lines.append(f"{len(results)} skill(s) checked, worst verdict first:")
            for entry in sorted(results, key=lambda r: (-r["exit_code"], r["skill"])):
                lines.append(f"  {entry['verdict']:10s} {entry['skill']} ({entry['path']})")
                for finding in entry["findings"]:
                    location = finding["file"] if finding["file"] else "(folder name)"
                    lines.append(f"      [{finding['check']}] {finding['severity'].upper()} {location}: {finding['message']}")
            lines.append(_summarise(verdict, all_findings))
        print("\n".join(lines))
    return exit_code


def main(argv: list[str] | None = None, home: Path | None = None) -> int:
    """Entry point. Returns the process exit code (0/1/2/3)."""
    args = list(sys.argv[1:] if argv is None else argv)

    if not args or args in (["--help"], ["-h"], ["help"]):
        print(USAGE, end="")
        return 0
    if "--help" in args or "-h" in args:
        # --help anywhere prints usage and exits 0 (even `check --help`).
        print(USAGE, end="")
        return 0

    if args[0] != "check":
        _print_error(f"Unknown command: {args[0]!r}\n{USAGE}")
        return 3

    rest = args[1:]
    as_json = "--json" in rest
    rest = [a for a in rest if a != "--json"]
    if any(a.startswith("-") for a in rest if a != "--installed"):
        unknown = next(a for a in rest if a.startswith("-") and a != "--installed")
        _print_error(f"Unknown option: {unknown}\n{USAGE}")
        return 3

    if "--installed" in rest:
        if len(rest) != 1:
            _print_error("--installed takes no target path.\n" + USAGE)
            return 3
        return _check_installed(as_json, home=home)

    if len(rest) != 1:
        _print_error("check needs exactly one target (a path, a GitHub URL, or --installed).\n" + USAGE)
        return 3

    target = rest[0]
    if _is_url(target):
        if parse_github_url(target) is None:
            message = f"Not a GitHub repository URL: {target}"
            if as_json:
                print(_json_report({
                    **_base_payload(target, "ERROR", 3, [], ["1", "2"]),
                    "error": message, "provenance": None,
                }))
            else:
                _print_error(message)
            return 3
        return _check_url(target, as_json)
    return _check_local(target, as_json)
