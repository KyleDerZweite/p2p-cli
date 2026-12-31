#!/usr/bin/env python3
"""Check local Markdown links, HTML links, and heading anchors.

External URLs are intentionally not fetched. The check is deterministic and
works offline so it can run in the fast local gate and CI.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "target", "node_modules", ".venv", "venv"}

MARKDOWN_LINK = re.compile(r"(!?)\[([^\]\n]+)\]\(([^)\n]+)\)")
HTML_LINK = re.compile(r"""(?:href|src)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$")
FENCE = re.compile(r"^ {0,3}(?:`{3,}|~{3,})")
INLINE_CODE = re.compile(r"`+[^`\n]*?`+")


def markdown_files() -> list[Path]:
    files = []
    for path in ROOT.rglob("*.md"):
        relative = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        files.append(path)
    return sorted(files)


def slugify(heading: str, counts: dict[str, int]) -> str:
    slug = heading.strip().lower()
    slug = re.sub(r"<[^>]+>", "", slug)
    slug = slug.replace("`", "")
    slug = re.sub(r"[*_~]", "", slug)
    slug = re.sub(r"[^\w\-\s]", "", slug, flags=re.UNICODE)
    slug = re.sub(r"\s+", "-", slug.strip())

    occurrence = counts.get(slug, 0)
    counts[slug] = occurrence + 1
    if occurrence:
        slug = f"{slug}-{occurrence}"
    return slug


def anchors_for(path: Path) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False

    for line in path.read_text(encoding="utf-8").splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = HEADING.match(line)
        if match:
            anchors.add(slugify(match.group(1), counts))

    return anchors


def clean_target(raw: str) -> str:
    target = raw.strip()
    if target.startswith("<") and ">" in target:
        return target[1 : target.index(">")]
    # Markdown links may include a title after the destination.
    return target.split()[0] if target.split() else ""


def check_target(
    source: Path,
    raw_target: str,
    anchor_cache: dict[Path, set[str]],
) -> str | None:
    target = clean_target(raw_target)
    if not target or target.startswith("#"):
        path_part = ""
        fragment = target[1:] if target.startswith("#") else ""
    else:
        parsed = urlsplit(target)
        if parsed.scheme:
            return None
        path_part = unquote(parsed.path)
        fragment = parsed.fragment

    if path_part:
        if path_part.startswith("/"):
            candidate = ROOT / path_part.lstrip("/")
        else:
            candidate = source.parent / path_part
        candidate = candidate.resolve()

        if not candidate.exists():
            return f"missing path: {target}"

        if fragment and candidate.is_file() and candidate.suffix.lower() == ".md":
            anchors = anchor_cache.setdefault(candidate, anchors_for(candidate))
            if fragment not in anchors:
                return f"missing heading anchor #{fragment}"
    elif fragment:
        anchors = anchor_cache.setdefault(source, anchors_for(source))
        if fragment not in anchors:
            return f"missing heading anchor #{fragment}"

    return None


def main() -> int:
    files = markdown_files()
    anchor_cache: dict[Path, set[str]] = {}
    errors: list[tuple[Path, str, str]] = []
    checked = 0

    for source in files:
        in_fence = False
        for line_number, line in enumerate(
            source.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if FENCE.match(line):
                in_fence = not in_fence
                continue
            if in_fence:
                continue

            scan_line = INLINE_CODE.sub("", line)
            targets = [match.group(3) for match in MARKDOWN_LINK.finditer(scan_line)]
            targets.extend(HTML_LINK.findall(scan_line))

            for target in targets:
                checked += 1
                problem = check_target(source, target, anchor_cache)
                if problem:
                    errors.append((source, target, f"{problem} (line {line_number})"))

    for source, target, problem in errors:
        print(f"{source.relative_to(ROOT)}: {target}: {problem}")

    if errors:
        print(f"\n{len(errors)} broken local Markdown link(s).", file=sys.stderr)
        return 1

    print(f"Markdown links OK: {checked} local link(s) across {len(files)} file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
