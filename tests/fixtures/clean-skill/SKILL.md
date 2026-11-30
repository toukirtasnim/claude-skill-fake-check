---
name: helper-check
description: Check a helper skill folder for common mistakes before you share it. Use when a skill does not trigger, a description looks vague, or a helper was just written.
---

# Helper Check

A small skill that checks another skill folder for common mistakes.

## What it checks

- The description names what the skill does and when to use it.
- The skill file is short enough to load quickly.
- No two skills in the folder share the same description.

## How to use it

1. Point the checker at the skill folder.
2. Read the list of findings.
3. Fix the top finding first, then re-check.

## Notes

- This skill is plain Markdown plus one small Python helper script.
- It never changes your files; it only reports what it finds.
- It works offline and needs no API key.
