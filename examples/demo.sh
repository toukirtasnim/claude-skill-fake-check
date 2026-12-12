#!/bin/sh
# One-command demo on the shipped fixtures: REAL, FAKE, then SUSPICIOUS.
set -u
cd "$(dirname "$0")/.." || exit 3
echo "== Clean skill (expect REAL, exit 0) =="
python3 -m skill_fake_check check tests/fixtures/clean-skill
echo "exit code: $?"
echo
echo "== TrojanPony-like copy (expect FAKE, exit 2) =="
python3 -m skill_fake_check check tests/fixtures/trojanpony-like
echo "exit code: $?"
echo
echo "== Dangerous install hook (expect SUSPICIOUS, exit 1) =="
python3 -m skill_fake_check check tests/fixtures/hook-skill
echo "exit code: $?"
