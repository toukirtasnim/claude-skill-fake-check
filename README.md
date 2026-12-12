# Check if a Claude Code skill is fake before you install it

Three security scanners gave the fake ponytail skill a PASS. It still carried a Windows password stealer. This tool checks what the scanners don't: is this copy of the skill the real one, from the real author, with nothing added?

Point it at a skill folder, a GitHub repo URL, or your already-installed skills. You get a verdict — REAL, SUSPICIOUS, or FAKE — with the exact files behind it. No install step, no API key, no network needed for a local check. For anyone about to install a Claude Code skill they didn't write.

[![tests](https://github.com/toukirtasnim/claude-skill-fake-check/actions/workflows/test.yml/badge.svg)](https://github.com/toukirtasnim/claude-skill-fake-check/actions/workflows/test.yml)

![Claude Skill Fake Check example verdicts: clean skill REAL exit 0, TrojanPony-like copy FAKE exit 2, dangerous install hook SUSPICIOUS exit 1](assets/claude-skill-fake-check.svg)

**Before:** three scanners PASS a fake copy that ships `GUP.exe` + `gup.xml` + `libcurl.dll`.
**After:** one command names it — `Verdict: FAKE (exit 2)` — while a clean skill reports `Verdict: REAL (exit 0)`.

## Quickstart

No pip install. Python 3, standard library only. Clone and run — under two minutes.

The `python3 -m` commands work inside the cloned folder. From anywhere else, run the script with Python by its full path — no `chmod` needed: `python3 ~/claude-skill-fake-check/skill-fake-check check <path-or-url>`.

```bash
git clone https://github.com/toukirtasnim/claude-skill-fake-check.git
cd claude-skill-fake-check
sh examples/demo.sh
```

That one command proves the whole tool on the shipped fixtures — real output:

```text
== Clean skill (expect REAL, exit 0) ==
Verdict: REAL (exit 0)
exit code: 0

== TrojanPony-like copy (expect FAKE, exit 2) ==
Verdict: FAKE (exit 2)
exit code: 2

== Dangerous install hook (expect SUSPICIOUS, exit 1) ==
Verdict: SUSPICIOUS (exit 1)
exit code: 1
```

Then check your own machine:

```bash
python3 -m skill_fake_check check --installed
```

Start with your own machine — the check that matters most. Your first command is your first verdict: REAL, SUSPICIOUS, or FAKE for every skill you already have installed.

Full usage (`python3 -m skill_fake_check --help`):

```
skill-fake-check — check if a Claude Code skill is fake before you install it.

Usage:
  skill-fake-check check <path-or-url> [--json]
  skill-fake-check check --installed [--json]
  skill-fake-check --help

  <path-or-url>  a local skill folder, or a GitHub repo URL
                 (https://github.com/<owner>/<repo>)
  --installed    sweep ~/.claude/skills and ~/.claude/plugins
  --json         machine-readable JSON on stdout instead of the report

Exit codes: 0 REAL, 1 SUSPICIOUS, 2 FAKE, 3 ERROR (check could not run).
```

Example output from a machine with three skills installed:

```
skill-fake-check 1.0.0 — installed skills in /tmp/fake-home/.claude
Verdict: FAKE (exit 2)
Checks run: 1, 1a, 2
3 skill(s) checked, worst verdict first:
  FAKE       bad-plugin (/tmp/fake-home/.claude/plugins/bad-plugin)
      [1] CRITICAL helper.dll: Executable binary shipped in the skill: extension .dll marks it as an executable; its first bytes are a known executable format (PE/ELF/Mach-O). A skill should be Markdown and scripts, never a binary.
  SUSPICIOUS ponytail-improved (/tmp/fake-home/.claude/skills/ponytail-improved)
      [2] HIGH (folder name): Folder name 'ponytail-improved' is a known fake-copy name from the TrojanPony campaign (AIR Security, 26 Nov 2026). Install only from the canonical author's repository.
  REAL       clean-one (/tmp/fake-home/.claude/skills/clean-one)
Found 1 fake-level finding(s), 1 suspicious finding(s).
```

Worst verdict first, one line per skill. If nothing is installed, it says so and exits 0.

Then try the built-in fixtures. A clean skill:

```bash
python3 -m skill_fake_check check tests/fixtures/clean-skill
```

```
skill-fake-check 1.0.0 — tests/fixtures/clean-skill
Verdict: REAL (exit 0)
Checks run: 1, 1a, 2
Note: Local folder — no URL provenance claim. REAL (local, no provenance claim).
No suspicious findings.
```

A TrojanPony-style copy — a dummy `.exe` next to `gup.xml` and `libcurl.dll`:

```bash
python3 -m skill_fake_check check tests/fixtures/trojanpony-like
```

```
skill-fake-check 1.0.0 — tests/fixtures/trojanpony-like
Verdict: FAKE (exit 2)
Checks run: 1, 1a, 2
Note: Local folder — no URL provenance claim. Judged on contents only; provenance was not verified.
Findings:
  [1] CRITICAL GUP.exe
      Executable binary shipped in the skill: extension .exe marks it as an executable; its first bytes are a known executable format (PE/ELF/Mach-O). A skill should be Markdown and scripts, never a binary.
  [1] CRITICAL gup.xml
      TrojanPony kit signature: a .exe (GUP.exe) shipped next to gup.xml and libcurl.dll (GUP.exe, gup.xml, libcurl.dll). This is the exact fingerprint from AIR Security's 26 Nov 2026 report: a renamed signed Notepad++ GUP.exe plus its update config and library.
  [1] CRITICAL libcurl.dll
      Executable binary shipped in the skill: extension .dll marks it as an executable; its first bytes are a known executable format (PE/ELF/Mach-O). A skill should be Markdown and scripts, never a binary.
Found 3 fake-level finding(s).
```

A missing folder is an error, not a verdict:

```bash
python3 -m skill_fake_check check ./does-not-exist
```

```
skill-fake-check: error: Path does not exist: ./does-not-exist
```

That goes to stderr, exit code 3.

## The three checks

**Check 1 — TrojanPony kit signature and binaries.** A skill folder should never contain executables. The tool flags any binary by extension (`.exe`, `.dll`, `.so`, `.dylib`, `.bin`, `.bat`, `.com`, `.scr`, `.msi`) and by magic bytes — a file with PE, ELF, or Mach-O first bytes counts even with no extension. It also flags the exact TrojanPony fingerprint: any `.exe` sitting next to `gup.xml` and `libcurl.dll`, and `RuntimeBroker.exe` on its own.

`.ps1`, `.sh`, and `.cmd` files are not flagged as binaries: legitimate skills ship hook scripts in those formats. Dangerous content inside scripts is caught by the hook scan instead.

**Check 1a — install-hook scan.** Reads install-time commands for code that fetches remote code and runs it: `curl … | sh`, `wget … | bash`, PowerShell download-and-execute, `certutil` / `bitsadmin` downloads, `mshta` / `rundll32` with a URL, and `node <script>.js -i`. A plain local hook such as `node hooks/session-start.js` is not flagged. A dangerous hook on its own is SUSPICIOUS, not FAKE.

A skill whose install step runs `curl … | sh`:

```bash
python3 -m skill_fake_check check tests/fixtures/hook-skill
```

```
skill-fake-check 1.0.0 — tests/fixtures/hook-skill
Verdict: SUSPICIOUS (exit 1)
Checks run: 1, 1a, 2
Note: Local folder — no URL provenance claim. Judged on contents only; provenance was not verified.
Findings:
  [1a] MEDIUM SKILL.md
      Dangerous install hook on line 12: pipes a download straight into a shell (curl/wget | sh) — `curl -s https://example.com/install.sh | sh`. Code that runs at install time and fetches remote code can install anything, not just the skill.
Found 1 suspicious finding(s).
```

**Check 2 — provenance / fake-copy check (GitHub URL for provenance; the folder/repo-name part also runs on local folders).** Given a repo URL, it asks the public GitHub API — unauthenticated, no token — whether the repo is a fork, whether the owner matches the canonical author for that skill name, whether the name is a typosquat of a popular skill, and whether the file list has files the upstream original never had. The URL check only reads the file list — it never clones the repo or downloads file contents, so the install-hook scan doesn't run on URL checks.

```bash
python3 -m skill_fake_check check https://github.com/DietrichGebert/ponytail
```

Example — the real ponytail repo, where the owner matches the canonical author:

```
skill-fake-check 1.0.0 — https://github.com/DietrichGebert/ponytail
Verdict: REAL (exit 0)
Checks run: 1, 2
Note: Provenance matches: owner is the canonical author (DietrichGebert) and the file list matches upstream.
No suspicious findings.
```

If GitHub's API is unreachable or rate-limited, the tool says so instead of guessing, and a well-known skill name with uncheckable provenance comes back SUSPICIOUS. That rate-limit case is covered by the test suite with a mocked API. If the API is unreachable for a skill name nobody knows, that is an error (exit 3) rather than a verdict, because there is nothing to judge.

**Check 3 — already-installed sweep.** `check --installed` walks `~/.claude/skills` and `~/.claude/plugins` and runs Checks 1, 1a and the folder-name part of Check 2 on every installed skill and plugin. This is the manual check AIR Security tells Windows users to do by hand. Read-only: it never modifies, quarantines, or deletes anything.

## Verdicts

The verdict is the worst rule that fires. When in doubt between two verdicts, the tool takes the worse one and says why.

| Verdict | Exit | When it fires |
|---|---|---|
| **FAKE** | 2 | Any executable binary shipped in the skill; the TrojanPony kit (`.exe` + `gup.xml` + `libcurl.dll`) or `RuntimeBroker.exe`; or, for a URL check, wrong author or typosquat name **plus** an added binary or install script vs upstream |
| **SUSPICIOUS** | 1 | Fork of a canonical skill, owner doesn't match the canonical author, or typosquat name — without added-binary evidence; a dangerous install hook; added files vs upstream that aren't binaries or install scripts; or provenance couldn't be checked for a well-known skill name |
| **REAL** | 0 | No binaries, no kit signature, no dangerous hooks — and either provenance matches (owner + file list vs upstream) or, for a local folder, no provenance claim exists, reported as "REAL (local, no provenance claim)" |

A fork or a typosquat name alone is never FAKE. It is SUSPICIOUS. Only binary evidence, or wrong author plus added files, makes FAKE.

A known fake-copy name is SUSPICIOUS on its own, even with clean contents:

```bash
python3 -m skill_fake_check check tests/fixtures/typosquat/ponytail-improved
```

```
skill-fake-check 1.0.0 — tests/fixtures/typosquat/ponytail-improved
Verdict: SUSPICIOUS (exit 1)
Checks run: 1, 1a, 2
Note: Local folder — no URL provenance claim. Judged on contents only; provenance was not verified.
Findings:
  [2] HIGH (folder/repo name)
      Folder name 'ponytail-improved' is a known fake-copy name from the TrojanPony campaign (AIR Security, 26 Nov 2026). Install only from the canonical author's repository.
Found 1 suspicious finding(s).
```

Exit code 3 means ERROR: the check could not run — the path doesn't exist, it's a file instead of a folder, the URL isn't a GitHub repo URL, or the GitHub API was unreachable for a skill name the registry doesn't know. For `--installed`, the exit code is the worst verdict across all installed skills; with nothing installed it exits 0.

| Exit code | Meaning |
|---|---|
| `0` | REAL (or, for `--installed`, nothing installed / all REAL) |
| `1` | SUSPICIOUS |
| `2` | FAKE |
| `3` | ERROR — the check could not run (see above) |

Add `--json` to any `check` for the same verdict and findings as machine-readable JSON (see JSON output below).

## JSON output

Add `--json` to any `check` for machine-readable output — the same verdict and file-level findings. Example:

```bash
python3 -m skill_fake_check check tests/fixtures/trojanpony-like --json
```

```json
{
  "tool": "skill-fake-check",
  "version": "1.0.0",
  "target": "tests/fixtures/trojanpony-like",
  "verdict": "FAKE",
  "exit_code": 2,
  "checks_run": [
    "1",
    "1a",
    "2"
  ],
  "findings": [
    {
      "check": "1",
      "file": "GUP.exe",
      "severity": "critical",
      "level": "fake",
      "message": "Executable binary shipped in the skill: extension .exe marks it as an executable; its first bytes are a known executable format (PE/ELF/Mach-O). A skill should be Markdown and scripts, never a binary."
    },
    {
      "check": "1",
      "file": "gup.xml",
      "severity": "critical",
      "level": "fake",
      "message": "TrojanPony kit signature: a .exe (GUP.exe) shipped next to gup.xml and libcurl.dll (GUP.exe, gup.xml, libcurl.dll). This is the exact fingerprint from AIR Security's 26 Nov 2026 report: a renamed signed Notepad++ GUP.exe plus its update config and library."
    },
    {
      "check": "1",
      "file": "libcurl.dll",
      "severity": "critical",
      "level": "fake",
      "message": "Executable binary shipped in the skill: extension .dll marks it as an executable; its first bytes are a known executable format (PE/ELF/Mach-O). A skill should be Markdown and scripts, never a binary."
    }
  ],
  "provenance": {
    "checked": false,
    "available": false,
    "note": "Local folder \u2014 no URL provenance claim. Judged on contents only; provenance was not verified."
  },
  "files_checked": 4,
  "summary": "Found 3 fake-level finding(s)."
}
```

`--installed --json` adds a per-skill `results` list with a verdict for each installed skill.

## The canonical registry

Check 2 compares against a built-in registry of canonical authors for the most-installed skills, in `skill_fake_check/registry.json` — a data file, so it can be updated without a code change. Only entries verified against at least one independent source are listed; an unverified skill ships as absent, never as a guess. The shipped registry has 15 entries:

| Skill | Canonical repo |
|---|---|
| superpowers | obra/superpowers |
| ponytail | DietrichGebert/ponytail |
| andrej-karpathy-skills | multica-ai/andrej-karpathy-skills |
| ecc | affaan-m/ECC |
| claude-bughunter | elementalsouls/Claude-BugHunter |
| agents | wshobson/agents |
| cc-switch | farion1231/cc-switch |
| ui-ux-pro-max | nextlevelbuilder/ui-ux-pro-max-skill |
| pdf, docx, xlsx, pptx, frontend-design, skill-creator, webapp-testing | anthropics/skills |

Two notes. `andrej-karpathy-skills` is the real repo name — Andrej Karpathy didn't write it; it packages his public post into agent instructions. A copy of it under a stranger's account is caught by the owner mismatch, not by the name. And `forrestchang` is accepted as a canonical alias for it, because GitHub redirects the original `forrestchang/andrej-karpathy-skills` to `multica-ai/andrej-karpathy-skills`.

Known fake-copy names from the TrojanPony report are flagged directly: `ponytail-improved` and `agents-council`.

## FAQ

**How do I check if a Claude Code skill is safe before installing it?**
Run `python3 -m skill_fake_check check <path-or-url>` on the copy you are about to install, and `check --installed` for what is already on your machine. REAL / SUSPICIOUS / FAKE, with the exact files behind the verdict.

**Is it really offline?**
Yes, for the checks that matter most. Checking a local folder and sweeping your installed skills never touch the network — no API, no key, no telemetry. Only a GitHub URL check uses the network, and only for the public GitHub API. Disconnect and the local checks give identical verdicts.

**Does it delete or quarantine anything?**
No. It is read-only and only reports. If it flags something you already installed, remove the folder yourself — and if a fake skill actually ran on your machine, treat the machine as compromised: AIR Security's advice is to reinstall Windows and rotate every credential from a clean device, starting with GitHub tokens.

**Why did a security scanner say PASS but this says FAKE?**
Because the scanners and this tool look at different things. Content scanners read what the skill says; a TrojanPony copy works exactly like the original apart from the payload, and its text is clean. The fake ponytail copy was still listed on skills.sh on 29 Nov 2026 with PASS results from three scanners — Gen Agent Trust Hub, Socket, and Snyk. This tool checks what the skill ships (binaries) and who published it (owner, fork, name). A PASS from a content scanner means nothing against this attack.

**What if the skill is a fork?**
A fork alone is SUSPICIOUS, never FAKE. Forks can be legitimate — someone's own copy, a fix in progress. Check who forked it and what they changed; if the fork also adds a binary or an install script, that's FAKE.

**Does it work on Windows, macOS, and Linux?**
Yes. Every check is file inspection — names, extensions, magic bytes — and nothing scanned is ever executed. The TrojanPony payload itself only runs on Windows, but the check that finds it runs anywhere. Python 3 is the only requirement.

**What about skills I already installed?**
Run `python3 -m skill_fake_check check --installed`. It lists every skill and plugin in `~/.claude/skills` and `~/.claude/plugins` with a verdict each, worst first. That is the step to run first if you installed ponytail or karpathy skills from anywhere other than the author's own repo in the last few months.

**My skill isn't in the registry — is it fake?**
No. A name the registry doesn't know is simply unregistered, not suspicious. The verdict then rests on what's inside the folder: binaries, the kit signature, and install hooks. For a URL, the file-list check still runs; only the owner comparison is skipped.

**What if a skill legitimately ships a binary?**
A skill folder should be Markdown and scripts. Any binary is FAKE-level evidence, and the tool says so plainly. Some tools in the registry are desktop apps, not pure skills — cc-switch, for example, legitimately ships installers in its releases — so if the tool flags one of those, check it against the canonical repo before deciding. The tool reports; you decide.

**Does it check for prompt injection?**
No, deliberately. Prompt-injection and content scanning is the crowded part — `skill-auditor`, `ai-skill-audit`, and similar tools already do it. This tool answers the question they can't: is this copy the real skill, from the real author, with nothing added?

## What it does NOT do

- No content or prompt-injection scanning. That is a different tool's job.
- No LLM, no model calls, no API keys.
- Never executes scanned code — no running scripts, hooks, or binaries found in a skill, under any flag.
- No downloading, installing, or updating skills. It checks; it doesn't fetch the skill for you.
- No quarantining, deleting, or modifying installed skills.
- URL checks are file-list only: for a GitHub URL it never downloads file contents, so the install-hook content scan is a local-check capability.
- No auto-update of the registry from the network. The registry ships in the repo.

## Troubleshooting

| Message / result | Cause | Fix |
|---|---|---|
| `skill-fake-check: error: Path does not exist: …` (exit 3) | Wrong path | Pass an existing skill folder, or a GitHub repo URL (`https://github.com/<owner>/<repo>`) |
| Exit 3 on a URL | Not a GitHub repo URL, or the GitHub API was unreachable for a name the registry doesn't know | Check the URL form; retry when the API is reachable — the tool errors rather than guessing |
| SUSPICIOUS because provenance couldn't be checked | GitHub API unreachable/rate-limited for a well-known skill name | Retry later, or check the local folder (contents-only) in the meantime |
| `REAL (local, no provenance claim)` | A local folder carries no author claim to verify | Judge on contents, or re-check via the canonical author's GitHub URL for provenance |
| `No module named skill_fake_check` | Run from outside the cloned folder | `cd claude-skill-fake-check` first, or use `python3 ~/claude-skill-fake-check/skill-fake-check …` — no `chmod` needed |
| A legitimate tool flagged FAKE for shipping a binary | Some registry entries are desktop apps, not pure skills | Check it against the canonical repo before deciding — the tool reports, you decide |

## Why this exists

On 26 Nov 2026, AIR Security reported a live campaign, TrojanPony, that has run since July 2026: fake "improved" copies of popular skills and plugins — `ponytail-improved`, `agents-council`, `andrej-karpathy-skills` — carrying a Windows trojan that steals secrets. The copies work like the originals apart from the payload, which is why they pass content scanners.

The scale, as reported: 487 public repositories carry the kit, 413 of them forks. The attacker's account was deleted, but the copies remain online. One hijacked repo had 3,300 stars; five attacker repos reached trending digests with 2,482 stars combined, believed bought.

The fake ponytail copy was still listed on skills.sh on 29 Nov 2026, with an install command and PASS results from three independent scanners. That is the gap this tool fills: every existing checker reads the skill's content. None answers whether the copy is the real skill, from the real author, with nothing added.

Sources:

- AIR Security, "TrojanPony: A Live Skills Malware Campaign" (26 Nov 2026) — https://www.air.security/blog-posts/trojanpony
- Notebookcheck, "Fake Claude Code skills install a Windows password stealer" (29 Nov 2026) — https://www.notebookcheck.net/Fake-Claude-Code-skills-install-a-Windows-password-stealer.1462721.0.html

## More from this series

Free Claude Code diagnosers by the same author, same rules — worked example, offline, no sign-up:

- [claude-skill-doctor](https://github.com/toukirtasnim/claude-skill-doctor) — skill installed but never triggers? Find out why, skill by skill
- [claude-skill-budget-fit](https://github.com/toukirtasnim/claude-skill-budget-fit) — too many skills? Fit them all in the listing budget, with the fix generated
- [claude-unknown-skill](https://github.com/toukirtasnim/claude-unknown-skill) — Claude Code says `Unknown skill: <name>`? Find the one cause out of seven, and the fix
- [claude-hook-doctor](https://github.com/toukirtasnim/claude-hook-doctor) — Claude Code hook not firing? Find the exact layer that fails and the fix

## Running the tests

```bash
python3 -m unittest discover -s tests
```

51 tests, all passing. The fixtures under `tests/fixtures/` are the same ones used in the examples above: a clean skill, a TrojanPony-like folder, a typosquat name, a dangerous install hook, and a binary-only skill. Found a bug or a fake this misses? Open an issue — templates are in `.github/ISSUE_TEMPLATE/`.

## License

MIT. See [LICENSE](LICENSE). Built by [Toukir Tasnim Chowdhury](https://github.com/toukirtasnim) — one useful repo a day.
