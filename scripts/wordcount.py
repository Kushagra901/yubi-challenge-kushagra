"""Enforce the 800-word limit on SUBMISSION.md after stripping fenced code blocks."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MAX_WORDS = 800
_FENCE_RE = re.compile(r"(```.*?```|~~~.*?~~~)", re.DOTALL)


def count_words(markdown_text: str) -> int:
    """Return word count of markdown_text after removing fenced code blocks."""
    stripped = _FENCE_RE.sub(" ", markdown_text)
    return len(stripped.split())


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for submission word-count check."""
    parser = argparse.ArgumentParser(description="Check SUBMISSION.md word count.")
    parser.add_argument("path", nargs="?", default="SUBMISSION.md", help="Markdown file path")
    parser.add_argument("--max-words", type=int, default=MAX_WORDS, help="Maximum allowed words")
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_file():
        print(f"ERROR: file not found: {target}", file=sys.stderr)
        return 1

    text = target.read_text(encoding="utf-8")
    words = count_words(text)
    print(f"{target}: {words} words (limit {args.max_words})")
    if words > args.max_words:
        print(f"ERROR: word count {words} exceeds limit {args.max_words}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
