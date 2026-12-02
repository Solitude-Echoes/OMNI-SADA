#!/usr/bin/env python3
"""Build deterministic, lossless navigation indexes for OMNI-SADA references."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
from collections import Counter
from pathlib import Path


HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
CATALOG_ROW_RE = re.compile(
    r"^\|\s*`(?P<file>[^`]+\.md)`\s*\|\s*(?P<mode>CORE|DOMAIN|SEARCH|FALLBACK|DATA|MAINT)\s*\|"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def load_modes(catalog: Path) -> dict[str, str]:
    modes: dict[str, str] = {}
    if not catalog.exists():
        return modes
    for line in catalog.read_text(encoding="utf-8-sig").splitlines():
        match = CATALOG_ROW_RE.match(line)
        if match:
            modes[match.group("file")] = match.group("mode")
    return modes


def load_quality(path: Path) -> tuple[dict, dict[str, dict]]:
    data = read_json(path)
    default = data.get("default", {"classification": "core", "weight": 1.0, "tags": []})
    rules = {rule["file"]: rule for rule in data.get("rules", [])}
    return default, rules


def iter_headings(lines: list[str]):
    fence_char = ""
    fence_len = 0
    in_fence = False
    for line_number, line in enumerate(lines, start=1):
        fence = FENCE_RE.match(line)
        if fence:
            marker = fence.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue
        if in_fence:
            continue
        match = HEADING_RE.match(line)
        if match:
            yield {
                "line": line_number,
                "level": len(match.group(1)),
                "title": match.group(2).strip(),
            }


def deterministic_gzip_jsonl(rows: list[dict]) -> bytes:
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz:
        with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as writer:
            for row in rows:
                writer.write(json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
                writer.write("\n")
    return buffer.getvalue()


def build(skill_dir: Path) -> tuple[bytes, bytes, bytes, dict]:
    references_dir = skill_dir / "references"
    indexes_dir = skill_dir / "indexes"
    quality_path = indexes_dir / "reference-quality.json"
    catalog_path = references_dir / "reference-catalog.md"

    default_quality, quality_rules = load_quality(quality_path)
    modes = load_modes(catalog_path)
    file_rows: list[dict] = []
    heading_rows: list[dict] = []
    navigation_rows: list[dict] = []

    for path in sorted(references_dir.glob("*.md"), key=lambda p: p.name.casefold()):
        raw = path.read_bytes()
        text = raw.decode("utf-8-sig")
        lines = text.splitlines()
        headings = list(iter_headings(lines))
        quality = dict(default_quality)
        quality.update(quality_rules.get(path.name, {}))
        quality.pop("file", None)
        reason = quality.pop("reason", "")
        mode = modes.get(path.name, "MAINT" if path.name == "reference-catalog.md" else "SEARCH")
        file_row = {
            "file": path.name,
            "sha256": sha256_bytes(raw),
            "bytes": len(raw),
            "lines": len(lines),
            "mode": mode,
            "classification": quality.get("classification", "core"),
            "weight": float(quality.get("weight", 1.0)),
            "tags": quality.get("tags", []),
            "quality_reason": reason,
            "heading_count": len(headings),
            "h1_count": sum(1 for heading in headings if heading["level"] == 1),
        }
        file_rows.append(file_row)

        stack: list[dict] = []
        logical_module = headings[0]["title"] if headings else path.stem
        modules: list[dict] = []
        for position, heading in enumerate(headings):
            next_line = headings[position + 1]["line"] if position + 1 < len(headings) else len(lines) + 1
            while stack and stack[-1]["level"] >= heading["level"]:
                stack.pop()
            marker = re.search(r"本文件内已合并\s*[:：]\s*([^）]+)", heading["title"])
            following = lines[heading["line"]:min(len(lines), heading["line"] + 10)]
            frontmatter_module = any(re.match(r"^name:\s*\S+", line.strip(), re.I) for line in following)
            if marker or frontmatter_module:
                logical_module = marker.group(1).strip() if marker else heading["title"]
                modules.append({"title": logical_module, "line": heading["line"]})
            heading_rows.append(
                {
                    "file": path.name,
                    "line": heading["line"],
                    "end_line": max(heading["line"], next_line - 1),
                    "level": heading["level"],
                    "title": heading["title"],
                    "mode": mode,
                    "classification": file_row["classification"],
                    "weight": file_row["weight"],
                    "tags": file_row["tags"],
                    "parent_title": stack[-1]["title"] if stack else None,
                    "parent_line": stack[-1]["line"] if stack else None,
                    "logical_module": logical_module,
                    "section_path": [item["title"] for item in stack] + [heading["title"]],
                }
            )
            stack.append(heading)
        levels = Counter(heading["level"] for heading in headings)
        h2_ratio = round(levels.get(2, 0) / max(1, len(headings) - levels.get(1, 0)), 4)
        navigation_rows.append({
            "file": path.name,
            "headings": len(headings),
            "heading_levels": {str(level): count for level, count in sorted(levels.items())},
            "h2_ratio_excluding_h1": h2_ratio,
            "flat_navigation": h2_ratio >= 0.9 and len(headings) >= 100,
            "logical_modules": modules,
            "navigation_policy": (
                "Use logical_module/section_path index and search_knowledge.py; heading levels are preserved losslessly."
                if h2_ratio >= 0.9 and len(headings) >= 100 else
                "Use heading hierarchy and section_path."
            ),
        })

    indexed_names = {row["file"] for row in file_rows}
    unknown_quality_rules = sorted(set(quality_rules) - indexed_names)
    if unknown_quality_rules:
        raise ValueError(
            "reference-quality.json contains unknown files: " + ", ".join(unknown_quality_rules)
        )

    manifest = {
        "schema": 1,
        "policy": "lossless-navigation-index",
        "source_root": "references",
        "file_count": len(file_rows),
        "heading_count": len(heading_rows),
        "files": file_rows,
    }
    manifest_bytes = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    heading_bytes = deterministic_gzip_jsonl(heading_rows)
    navigation = {
        "schema": 1,
        "policy": "semantic-navigation-overlay-without-destructive-heading-rewrite",
        "files": navigation_rows,
        "flat_files": [row["file"] for row in navigation_rows if row["flat_navigation"]],
    }
    navigation_bytes = (json.dumps(navigation, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    stats = {
        "files": len(file_rows),
        "headings": len(heading_rows),
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "headings_sha256": sha256_bytes(heading_bytes),
        "navigation_sha256": sha256_bytes(navigation_bytes),
        "flat_files": len(navigation["flat_files"]),
    }
    return manifest_bytes, heading_bytes, navigation_bytes, stats


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--skill-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="OMNI-SADA skill root (default: script parent directory)",
    )
    parser.add_argument("--check", action="store_true", help="Verify committed indexes are current")
    args = parser.parse_args()

    skill_dir = args.skill_dir.resolve()
    indexes_dir = skill_dir / "indexes"
    manifest_path = indexes_dir / "reference-files.json"
    headings_path = indexes_dir / "reference-headings.jsonl.gz"
    navigation_path = indexes_dir / "reference-navigation.json"
    try:
        manifest_bytes, heading_bytes, navigation_bytes, stats = build(skill_dir)
    except Exception as exc:  # concise CLI failure, detailed exception remains visible
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.check:
        stale: list[str] = []
        if not manifest_path.exists() or manifest_path.read_bytes() != manifest_bytes:
            stale.append(str(manifest_path))
        if not headings_path.exists() or headings_path.read_bytes() != heading_bytes:
            stale.append(str(headings_path))
        if not navigation_path.exists() or navigation_path.read_bytes() != navigation_bytes:
            stale.append(str(navigation_path))
        if stale:
            print("STALE: " + ", ".join(stale), file=sys.stderr)
            return 1
        print(
            f"OK: references={stats['files']} headings={stats['headings']} "
            f"manifest={stats['manifest_sha256'][:12]} headings_index={stats['headings_sha256'][:12]} "
            f"flat_navigation={stats['flat_files']}"
        )
        return 0

    indexes_dir.mkdir(parents=True, exist_ok=True)
    manifest_path.write_bytes(manifest_bytes)
    headings_path.write_bytes(heading_bytes)
    navigation_path.write_bytes(navigation_bytes)
    print(
        f"BUILT: references={stats['files']} headings={stats['headings']} "
        f"manifest={manifest_path} headings_index={headings_path} navigation={navigation_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
