#!/usr/bin/env python3
"""Convert inherited “本文件内已合并” pseudo-links into explicit local anchors."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


MARKER_RE = re.compile(r"本文件内已合并\s*[:：]\s*([^）)#\s]+?\.md)", re.I)
HEADING_RE = re.compile(r"(?m)^(#{2,6})\s+.*?本文件内已合并\s*[:：]\s*([^）)#\s]+?\.md)[^\r\n]*$")
LINK_RE = re.compile(r"(?P<prefix>!?\[[^\]\r\n]*\]\()(?P<target>[^)\r\n]*本文件内已合并[^)\r\n]*)(?P<close>\))")


def configure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="backslashreplace")


def slug(value: str) -> str:
    stem = value.casefold().removesuffix(".md")
    cleaned = re.sub(r"[^a-z0-9]+", "-", stem).strip("-")
    if not cleaned:
        cleaned = "section"
    return f"merged-{cleaned}"


def normalize_file(path: Path, apply: bool) -> dict:
    text = path.read_text(encoding="utf-8")
    anchors: dict[str, str] = {}
    inserted = 0

    def heading_replace(match: re.Match[str]) -> str:
        nonlocal inserted
        filename = match.group(2)
        base = slug(filename)
        anchor = base
        suffix = 2
        existing = set(anchors.values())
        while anchor in existing and anchors.get(filename.casefold()) != anchor:
            anchor = f"{base}-{suffix}"
            suffix += 1
        anchors.setdefault(filename.casefold(), anchor)
        start = match.start()
        previous = text[max(0, start - len(anchor) - 20):start]
        if f'<a id="{anchor}"></a>' in previous:
            return match.group(0)
        inserted += 1
        return f'<a id="{anchor}"></a>\n{match.group(0)}'

    normalized = HEADING_RE.sub(heading_replace, text)
    fallback_anchors = 0
    exact_heading_anchors = 0
    semantic_headings = []
    for heading in re.finditer(r"(?m)^#{2,6}\s+(.+?)\s*$", normalized):
        title = heading.group(1).strip().strip("`").casefold()
        semantic_headings.append((title, heading.start()))
    first_reference: dict[str, int] = {}
    for match in LINK_RE.finditer(normalized):
        marker = MARKER_RE.search(match.group("target"))
        if not marker:
            continue
        filename = marker.group(1)
        key = filename.casefold()
        if key not in anchors:
            anchors[key] = slug(filename)
            stem = Path(filename).stem.casefold()
            exact = next((position for title, position in semantic_headings if title == stem), None)
            first_reference[key] = exact if exact is not None else normalized.rfind("\n", 0, match.start()) + 1
            if exact is not None:
                exact_heading_anchors += 1
    insertions: dict[int, list[str]] = {}
    for key, position in first_reference.items():
        insertions.setdefault(position, []).append(anchors[key])
    for position in sorted(insertions, reverse=True):
        block = "".join(f'<a id="{anchor}"></a>\n' for anchor in sorted(insertions[position]))
        normalized = normalized[:position] + block + normalized[position:]
        fallback_anchors += len(insertions[position])
    converted = 0
    unresolved: list[str] = []

    def link_replace(match: re.Match[str]) -> str:
        nonlocal converted
        marker = MARKER_RE.search(match.group("target"))
        if not marker:
            unresolved.append(match.group(0))
            return match.group(0)
        filename = marker.group(1)
        anchor = anchors.get(filename.casefold())
        if not anchor:
            unresolved.append(match.group(0))
            return match.group(0)
        converted += 1
        return f'{match.group("prefix")}#{anchor}{match.group("close")}'

    normalized = LINK_RE.sub(link_replace, normalized)
    remaining = len(LINK_RE.findall(normalized))
    changed = normalized != text
    if apply and changed:
        path.write_text(normalized, encoding="utf-8", newline="\n")
    return {
        "file": path.name,
        "changed": changed,
        "anchors_inserted": inserted,
        "fallback_first_reference_anchors": fallback_anchors,
        "exact_heading_anchors": exact_heading_anchors,
        "links_converted": converted,
        "remaining_pseudo_links": remaining,
        "unresolved_samples": unresolved[:20],
    }


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--references", type=Path, default=Path(__file__).resolve().parents[1] / "references")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    results = [normalize_file(path, args.apply) for path in sorted(args.references.glob("*.md"))]
    payload = {
        "schema": 1,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "mode": "apply" if args.apply else "dry-run",
        "files_changed": sum(item["changed"] for item in results),
        "anchors_inserted": sum(item["anchors_inserted"] for item in results),
        "fallback_first_reference_anchors": sum(item["fallback_first_reference_anchors"] for item in results),
        "exact_heading_anchors": sum(item["exact_heading_anchors"] for item in results),
        "links_converted": sum(item["links_converted"] for item in results),
        "remaining_pseudo_links": sum(item["remaining_pseudo_links"] for item in results),
        "files": [item for item in results if item["changed"] or item["remaining_pseudo_links"]],
    }
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        print(args.output)
    else:
        print(rendered, end="")
    return 1 if payload["remaining_pseudo_links"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
