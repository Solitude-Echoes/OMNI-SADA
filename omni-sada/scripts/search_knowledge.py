#!/usr/bin/env python3
"""Search OMNI-SADA headings and optional original bodies without modifying sources."""

from __future__ import annotations

import argparse
import bisect
import gzip
import json
import re
import sys
from pathlib import Path


TOKEN_RE = re.compile(r"[A-Za-z0-9_.+#/-]+|[\u3400-\u9fff]{2,}")
MODE_WEIGHTS = {"CORE": 1.2, "DOMAIN": 1.0, "SEARCH": 0.85, "FALLBACK": 0.65, "DATA": 0.5, "MAINT": 0.65}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def query_terms(query: str) -> list[str]:
    terms = [token.casefold() for token in TOKEN_RE.findall(query)]
    compact = query.strip().casefold()
    if compact and compact not in terms:
        terms.insert(0, compact)
    return list(dict.fromkeys(term for term in terms if term))


def text_score(text: str, terms: list[str], phrase: str) -> float:
    value = text.casefold()
    score = 0.0
    if phrase and phrase in value:
        score += 12.0
    for term in terms:
        if term in value:
            score += 3.0 + min(len(term), 20) / 10.0
    return score


def load_headings(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def load_section_audit(path: Path) -> tuple[dict[tuple[str, int], dict], dict[str, list[tuple[int, dict]]]]:
    exact: dict[tuple[str, int], dict] = {}
    by_file: dict[str, list[tuple[int, dict]]] = {}
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            exact[(row["file"], row["line"])] = row
            by_file.setdefault(row["file"], []).append((row["line"], row))
    return exact, by_file


def section_for_line(by_file: dict[str, list[tuple[int, dict]]], filename: str, line: int) -> dict | None:
    rows = by_file.get(filename, [])
    if not rows:
        return None
    position = bisect.bisect_right([item[0] for item in rows], line) - 1
    return rows[position][1] if position >= 0 else None


def audit_multiplier(audit: dict | None) -> float:
    if not audit:
        return 1.0
    trust = 0.65 + float(audit.get("trust_score", 55)) / 200.0
    duplicate = {"unique": 1.0, "near": 0.88, "exact": 0.72}.get(audit.get("duplicate_kind"), 1.0)
    return trust * duplicate


def context_for(path: Path, line_number: int, radius: int) -> tuple[int, int, str]:
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    start = max(1, line_number - radius)
    end = min(len(lines), line_number + radius)
    excerpt = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1))
    return start, end, excerpt


def noise_tags(line: str, patterns: list[dict]) -> tuple[list[str], float]:
    tags: list[str] = []
    multiplier = 1.0
    for rule in patterns:
        try:
            if re.search(rule["regex"], line):
                tags.append(rule.get("tag", rule["name"]))
                multiplier *= float(rule.get("weight", 1.0))
        except re.error:
            continue
    return tags, multiplier


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", help="Search phrase, technology, vulnerability class, or workflow topic")
    parser.add_argument("--skill-dir", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--mode", action="append", help="Limit to catalog mode; repeatable")
    parser.add_argument("--file", action="append", help="Limit to exact reference filename; repeatable")
    parser.add_argument("--limit", type=int, default=12)
    parser.add_argument("--context", type=int, default=3, help="Context lines around each result")
    parser.add_argument("--body", action="store_true", help="Also search original reference body lines")
    parser.add_argument(
        "--all-files",
        action="store_true",
        help="With --body, scan every reference instead of heading-ranked candidate files",
    )
    parser.add_argument(
        "--include-noise",
        action="store_true",
        help="Do not apply file-level or line-level quality downranking",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    parser.add_argument("--output", type=Path, help="Write JSON output to this path (implies --json)")
    args = parser.parse_args()

    skill_dir = args.skill_dir.resolve()
    references_dir = skill_dir / "references"
    indexes_dir = skill_dir / "indexes"
    manifest_path = indexes_dir / "reference-files.json"
    headings_path = indexes_dir / "reference-headings.jsonl.gz"
    quality_path = indexes_dir / "reference-quality.json"
    section_audit_path = indexes_dir / "reference-section-audit.jsonl.gz"
    for required in (manifest_path, headings_path, quality_path, section_audit_path):
        if not required.exists():
            print(f"ERROR: missing {required}; run build_reference_index.py", file=sys.stderr)
            return 2

    manifest = load_json(manifest_path)
    quality = load_json(quality_path)
    file_meta = {row["file"]: row for row in manifest["files"]}
    patterns = quality.get("noise_patterns", [])
    section_audit, audit_by_file = load_section_audit(section_audit_path)
    terms = query_terms(args.query)
    phrase = args.query.strip().casefold()
    allowed_modes = {mode.upper() for mode in args.mode or []}
    allowed_files = set(args.file or [])
    heading_results: list[dict] = []

    for row in load_headings(headings_path):
        if allowed_modes and row["mode"] not in allowed_modes:
            continue
        if allowed_files and row["file"] not in allowed_files:
            continue
        score = text_score(row["title"], terms, phrase)
        score += text_score(row["file"], terms, phrase) * 0.6
        score += text_score(" ".join(row.get("tags", [])), terms, phrase) * 0.35
        if score <= 0:
            continue
        score *= MODE_WEIGHTS.get(row["mode"], 1.0)
        audit = section_audit.get((row["file"], row["line"]))
        score *= audit_multiplier(audit)
        if not args.include_noise:
            score *= float(row.get("weight", 1.0))
        result = dict(row)
        result["source"] = "heading"
        result["score"] = round(score, 4)
        if audit:
            result["section_audit"] = {
                "trust_score": audit["trust_score"],
                "trust_grade": audit["trust_grade"],
                "source_tier": audit["source_tier"],
                "source_scope": audit.get("source_scope", "section"),
                "explicit_section_source_evidence": audit.get("explicit_section_source_evidence", False),
                "duplicate_kind": audit["duplicate_kind"],
                "duplicate_of": audit["duplicate_of"],
                "audit_signals": audit["audit_signals"],
            }
        heading_results.append(result)

    heading_results.sort(key=lambda item: (-item["score"], item["file"], item["line"]))

    body_results: list[dict] = []
    if args.body:
        if allowed_files:
            scan_files = [name for name in allowed_files if name in file_meta]
        elif args.all_files:
            scan_files = list(file_meta)
        else:
            scan_files = list(dict.fromkeys(row["file"] for row in heading_results[: max(20, args.limit * 3)]))
        for filename in scan_files:
            meta = file_meta[filename]
            if allowed_modes and meta["mode"] not in allowed_modes:
                continue
            path = references_dir / filename
            with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
                for line_number, line in enumerate(handle, start=1):
                    score = text_score(line, terms, phrase)
                    if score <= 0:
                        continue
                    tags, noise_multiplier = noise_tags(line, patterns)
                    score *= MODE_WEIGHTS.get(meta["mode"], 1.0)
                    audit = section_for_line(audit_by_file, filename, line_number)
                    score *= audit_multiplier(audit)
                    if not args.include_noise:
                        score *= float(meta.get("weight", 1.0)) * noise_multiplier
                    body_result = {
                            "source": "body",
                            "file": filename,
                            "line": line_number,
                            "level": 0,
                            "title": line.strip()[:240],
                            "mode": meta["mode"],
                            "classification": meta["classification"],
                            "weight": meta["weight"],
                            "tags": list(dict.fromkeys(meta.get("tags", []) + tags)),
                            "score": round(score, 4),
                        }
                    if audit:
                        body_result["section_audit"] = {
                            "trust_score": audit["trust_score"],
                            "trust_grade": audit["trust_grade"],
                            "source_tier": audit["source_tier"],
                            "source_scope": audit.get("source_scope", "section"),
                            "explicit_section_source_evidence": audit.get("explicit_section_source_evidence", False),
                            "duplicate_kind": audit["duplicate_kind"],
                            "duplicate_of": audit["duplicate_of"],
                            "audit_signals": audit["audit_signals"],
                        }
                    body_results.append(body_result)
        body_results.sort(key=lambda item: (-item["score"], item["file"], item["line"]))

    combined = (heading_results + body_results)
    combined.sort(key=lambda item: (-item["score"], item["source"] != "heading", item["file"], item["line"]))
    results: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for row in combined:
        key = (row["file"], row["line"])
        if key in seen:
            continue
        seen.add(key)
        start, end, excerpt = context_for(references_dir / row["file"], row["line"], max(0, args.context))
        result = dict(row)
        result.update({"context_start": start, "context_end": end, "excerpt": excerpt})
        results.append(result)
        if len(results) >= max(1, args.limit):
            break

    payload = {
        "query": args.query,
        "terms": terms,
        "policy": "original-content-preserved; noisy or context-sensitive sources are downranked, never removed",
        "count": len(results),
        "results": results,
    }
    if args.json or args.output:
        rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8", newline="\n")
            print(args.output)
        else:
            print(rendered, end="")
    else:
        print(f"query={args.query!r} results={len(results)}")
        for index, row in enumerate(results, start=1):
            print(
                f"[{index}] score={row['score']:.2f} {row['mode']}/{row['classification']} "
                f"{row['file']}:{row['line']} {row['title']}"
            )
            if row.get("tags"):
                print("    tags=" + ",".join(row["tags"]))
            audit = row.get("section_audit")
            if audit:
                print(
                    f"    audit=trust:{audit['trust_score']}/{audit['trust_grade']} "
                    f"source:{audit['source_tier']}/{audit.get('source_scope', 'section')} "
                    f"duplicate:{audit['duplicate_kind']}"
                )
            for line in row["excerpt"].splitlines():
                print("    " + line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
