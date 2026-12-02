#!/usr/bin/env python3
"""Audit Markdown local links and optionally normalize inherited missing upstream attachments."""

from __future__ import annotations

import argparse
import functools
import json
import re
import sys
import unicodedata
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path


LINK_RE = re.compile(r"(?P<image>!)?\[(?P<label>[^\]\r\n]*)\]\((?P<target>[^)\r\n]+)\)")
EXTERNAL_RE = re.compile(r"(?i)^(?:https?://|ftp://|mailto:|data:|javascript:)")


def configure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="backslashreplace")


def split_target(value: str) -> tuple[str, str]:
    value = urllib.parse.unquote(value.strip().strip("<>"))
    path, separator, fragment = value.partition("#")
    return path, fragment if separator else ""


def looks_like_local_path(value: str) -> bool:
    value = value.strip().strip("<>")
    if re.search(r"[|$'\"]|\(\?:|\[\^", value):
        return False
    if value.casefold() in {"license", "copying", "notice"}:
        return True
    if value.startswith(("./", "../", "/")) or "/" in value or "\\" in value:
        return True
    return bool(re.search(r"(?i)\.(?:md|txt|json|ya?ml|py|ps1|sh|c|cc|cpp|h|java|js|ts|xml|ini|conf|html?|png|jpe?g|gif|svg|pdf|mp4|webm|mov|zip|gz)$", value))


def mask_code(text: str) -> str:
    """Preserve offsets/newlines while hiding fenced and inline code from Markdown link parsing."""
    output = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines(keepends=True):
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence:
            marker = fence.group(1)
            if not in_fence:
                in_fence = True
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            output.append("".join("\n" if char == "\n" else "\r" if char == "\r" else " " for char in line))
            continue
        if in_fence:
            output.append("".join("\n" if char == "\n" else "\r" if char == "\r" else " " for char in line))
            continue
        output.append(re.sub(r"`[^`\r\n]*`", lambda match: " " * len(match.group(0)), line))
    return "".join(output)


def iter_links(text: str, masked: str):
    """Yield Markdown links with balanced target parentheses outside code."""
    cursor = 0
    while True:
        middle = masked.find("](", cursor)
        if middle < 0:
            return
        label_start = masked.rfind("[", masked.rfind("\n", 0, middle) + 1, middle)
        if label_start < 0:
            cursor = middle + 2
            continue
        depth = 1
        index = middle + 2
        while index < len(masked) and depth:
            char = masked[index]
            if char == "(" and (index == 0 or masked[index - 1] != "\\"):
                depth += 1
            elif char == ")" and (index == 0 or masked[index - 1] != "\\"):
                depth -= 1
            index += 1
        if depth:
            cursor = middle + 2
            continue
        image = label_start > 0 and masked[label_start - 1] == "!"
        start = label_start - 1 if image else label_start
        yield {
            "start": start,
            "end": index,
            "image": image,
            "label": text[label_start + 1:middle],
            "target": text[middle + 2:index - 1],
        }
        cursor = index


@functools.lru_cache(maxsize=None)
def markdown_anchors(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8-sig", errors="strict")
    masked = mask_code(text)
    anchors = set(re.findall(r'(?i)\b(?:id|name)=["\']([^"\']+)["\']', masked))
    occurrences: dict[str, int] = {}
    in_fence = False
    fence_character = ""
    fence_length = 0
    for line in text.splitlines():
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence:
            marker = fence.group(1)
            if not in_fence:
                in_fence = True
                fence_character, fence_length = marker[0], len(marker)
            elif marker[0] == fence_character and len(marker) >= fence_length:
                in_fence = False
            continue
        if in_fence:
            continue
        match = re.match(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        heading = re.sub(r"<[^>]+>", "", match.group(1))
        heading = re.sub(r"[`*~]", "", heading).casefold().strip()
        slug = "".join(
            character for character in heading
            if (
                not unicodedata.category(character).startswith(("P", "S"))
                or character in "-_"
            ) and character != "\ufe0f"
        )
        # GitHub replaces each whitespace character rather than collapsing a
        # run, so "A & B" becomes "a--b" after punctuation removal.
        slug = "".join("-" if character.isspace() else character for character in slug)
        if not slug:
            continue
        number = occurrences.get(slug, 0)
        occurrences[slug] = number + 1
        anchors.add(slug if number == 0 else f"{slug}-{number}")
    return anchors


def audit_file(path: Path, apply: bool) -> tuple[list[dict], int]:
    text = path.read_text(encoding="utf-8-sig", errors="strict")
    masked = mask_code(text)
    missing: list[dict] = []
    replacements: list[tuple[int, int, str]] = []
    for match in iter_links(text, masked):
        raw_target = match["target"].strip()
        if EXTERNAL_RE.match(raw_target):
            continue
        if not raw_target.startswith("#") and not looks_like_local_path(raw_target):
            continue
        local_path, fragment = split_target(raw_target)
        if not local_path:
            if fragment and fragment not in markdown_anchors(path):
                line = text.count("\n", 0, match["start"]) + 1
                missing.append({"file": path.name, "line": line, "target": raw_target, "reason": "missing-anchor"})
            continue
        resolved = (path.parent / local_path).resolve()
        if resolved.exists():
            if fragment and resolved.is_file() and resolved.suffix.casefold() in {".md", ".markdown"}:
                if fragment not in markdown_anchors(resolved):
                    line = text.count("\n", 0, match["start"]) + 1
                    missing.append({
                        "file": path.name, "line": line, "target": raw_target,
                        "reason": "missing-anchor-in-existing-file",
                    })
            continue
        line = text.count("\n", 0, match["start"]) + 1
        kind = "image" if match["image"] else "attachment-or-source"
        missing.append({
            "file": path.name,
            "line": line,
            "label": match["label"],
            "target": raw_target,
            "reason": "upstream-file-not-distributed",
            "kind": kind,
        })
        if apply:
            if match["image"]:
                replacement = f'上游图片未随包分发：{match["label"] or "未命名图片"}（`{raw_target}`）'
            else:
                replacement = (
                    f'{match["label"] or raw_target}（上游附件未随包分发：`{raw_target}`；'
                    "仅保留引用说明，测试方法以本文件已合并正文和当前工具输出为准）"
                )
            replacements.append((match["start"], match["end"], replacement))
    if apply and replacements:
        for start, end, replacement in reversed(replacements):
            text = text[:start] + replacement + text[end:]
        path.write_text(text, encoding="utf-8", newline="\n")
    return missing, len(replacements)


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--references", type=Path, default=Path(__file__).resolve().parents[1] / "references")
    parser.add_argument("--normalize-missing", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    all_missing = []
    normalized = 0
    for path in sorted(args.references.glob("*.md"), key=lambda item: item.name.casefold()):
        missing, replacements = audit_file(path, args.normalize_missing)
        all_missing.extend(missing)
        normalized += replacements
    payload = {
        "schema": 1,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "policy": "Missing inherited upstream files are never invented. Clickable broken links are converted to explicit non-link availability notes; merged pseudo-links use local anchors.",
        "mode": "normalize-missing" if args.normalize_missing else "audit",
        "missing_before_normalization": len(all_missing),
        "normalized_links": normalized,
        "records": all_missing,
    }
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        print(args.output)
    else:
        print(rendered, end="")
    return 0 if args.normalize_missing or not all_missing else 1


if __name__ == "__main__":
    raise SystemExit(main())
