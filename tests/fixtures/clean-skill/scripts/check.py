"""Helper script for the clean-skill fixture: count words in SKILL.md."""

from pathlib import Path


def count_words(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").split())


if __name__ == "__main__":
    print(count_words(Path(__file__).with_name("..").resolve() / "SKILL.md"))
