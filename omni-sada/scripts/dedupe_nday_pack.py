#!/usr/bin/env python3
"""Remove semantic-exact local artifact duplicates from an OMNI-SADA Nday pack."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sqlite3
import zlib
from pathlib import Path


STRICT_YAML_MATCH_RE = re.compile(
    r"(?im)(^\s*(?:words?|regex)\s*:|response\.(?:body|headers?)|contains\s*\(|"
    r"bcontains\s*\(|status_code\s*==\s*\d+.{0,120}(?:text|content))"
)
MOJIBAKE_RE = re.compile(r"\ufffd|锟斤拷|烫烫烫|屯屯屯")


def markdown_structure(text: str) -> tuple[bool, str]:
    headings = []
    fence_char = None
    fence_len = 0
    for number, line in enumerate(text.splitlines(), start=1):
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence_char is None and fence:
            fence_char = fence.group(1)[0]
            fence_len = len(fence.group(1))
            continue
        if fence_char is not None:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", line):
                fence_char = None
            continue
        heading = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if heading:
            headings.append((number, len(heading.group(1))))
    if fence_char is not None:
        return False, "unclosed-code-fence"
    if sum(1 for _, level in headings if level == 1) != 1:
        return False, "h1-count-not-one"
    for previous, current in zip(headings, headings[1:]):
        if current[1] > previous[1] + 1:
            return False, f"heading-jump:{previous[0]}->{current[0]}"
    return True, ""


def semantic_hash(kind: str, cves_json: str, content: bytes) -> str:
    text = zlib.decompress(content).decode("utf-8", errors="strict").casefold()
    normalized = re.sub(r"\s+", " ", text).strip()
    value = kind + "\n" + cves_json + "\n" + normalized
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def rebuild_fts(connection: sqlite3.Connection) -> None:
    connection.execute("DROP TABLE artifact_fts")
    connection.execute(
        "CREATE VIRTUAL TABLE artifact_fts USING fts5(title, cves, product, vulnerability_type, body, content='')"
    )
    for count, row in enumerate(connection.execute(
        "SELECT id,title,cve_ids_json,product,vulnerability_type,content_zlib FROM artifacts"
    ), start=1):
        artifact_id, title, cves_json, product, vulnerability_type, content = row
        body = zlib.decompress(content).decode("utf-8", errors="strict")[:100_000]
        connection.execute(
            "INSERT INTO artifact_fts(rowid,title,cves,product,vulnerability_type,body) VALUES(?,?,?,?,?,?)",
            (artifact_id, title, " ".join(json.loads(cves_json)), product or "", vulnerability_type or "", body),
        )
        if count % 25000 == 0:
            print(f"fts rebuild={count}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack-dir", type=Path, default=Path(__file__).resolve().parents[2] / "omni-sada-nday-pack")
    args = parser.parse_args()
    pack = args.pack_dir.resolve()
    database = pack / "catalog.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_artifact_aliases_artifact_id ON artifact_aliases(artifact_id)"
    )
    before = connection.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
    rows = connection.execute(
        """SELECT a.id,a.artifact_kind,a.cve_ids_json,a.content_zlib,a.quality_score,a.provenance_score,
        a.license_id,COALESCE(l.spdx_guess,''),a.sha256,a.source_collection,a.source_relpath
        FROM artifacts a LEFT JOIN licenses l ON l.id=a.license_id"""
    )
    canonical: dict[str, tuple[int, int, int, str, str, str]] = {}
    duplicate_pairs: list[tuple[int, str, str, str, str]] = []
    quality_pruned_ids: list[int] = []
    quality_pruned_count = 0
    quality_samples = []
    post_audit_path = pack / "audit" / "post-build-pruned.jsonl.gz"
    with gzip.open(post_audit_path, "wt", encoding="utf-8", newline="\n", compresslevel=9) as post_audit:
        for processed, (
            artifact_id, kind, cves, content, quality, provenance, license_id, spdx,
            sha256, source_collection, source_relpath,
        ) in enumerate(rows, start=1):
            prune_reason = ""
            decoded_text = zlib.decompress(content).decode("utf-8", errors="strict")
            if MOJIBAKE_RE.search(decoded_text):
                prune_reason = "mojibake-or-replacement-character"
            elif kind in ("yaml-detection-template", "python-poc-static") and (license_id is None or spdx == "UNKNOWN"):
                prune_reason = "missing-or-unrecognized-executable-license"
            elif kind == "vulnerability-document":
                valid_markdown, markdown_reason = markdown_structure(decoded_text)
                if not valid_markdown:
                    prune_reason = markdown_reason
            elif kind == "yaml-detection-template":
                if not STRICT_YAML_MATCH_RE.search(decoded_text):
                    prune_reason = "weak-status-or-expression-only-matcher"
            if prune_reason:
                record = {
                    "removed_id": artifact_id, "sha256": sha256, "source_collection": source_collection,
                    "source_relpath": source_relpath, "reason": prune_reason, "spdx": spdx,
                    "disposition": "quality-pruned",
                }
                post_audit.write(json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
                quality_pruned_ids.append(artifact_id)
                quality_pruned_count += 1
                if len(quality_samples) < 1000:
                    quality_samples.append(record)
                continue
            digest = semantic_hash(kind, cves, content)
            current = canonical.get(digest)
            if current is None:
                canonical[digest] = (
                    artifact_id, quality, provenance, source_collection, source_relpath, sha256
                )
                continue
            (
                current_id, current_quality, current_provenance,
                current_source_collection, current_source_relpath, current_sha256,
            ) = current
            if (quality, provenance, -artifact_id) > (current_quality, current_provenance, -current_id):
                canonical[digest] = (
                    artifact_id, quality, provenance, source_collection, source_relpath, sha256
                )
                duplicate_pairs.append(
                    (current_id, digest, current_source_collection, current_source_relpath, current_sha256)
                )
            else:
                duplicate_pairs.append((artifact_id, digest, source_collection, source_relpath, sha256))
            if processed % 25000 == 0:
                print(
                    f"quality scan={processed} pruned={quality_pruned_count} "
                    f"semantic_candidates={len(duplicate_pairs)}",
                    flush=True,
                )

        for artifact_id in quality_pruned_ids:
            connection.execute("DELETE FROM artifact_aliases WHERE artifact_id=?", (artifact_id,))
        connection.executemany("DELETE FROM artifacts WHERE id=?", ((artifact_id,) for artifact_id in quality_pruned_ids))

        # Resolve chains in the unlikely event a later duplicate replaced an earlier canonical.
        final_for_hash = {digest: value[0] for digest, value in canonical.items()}
        duplicate_count = 0
        duplicate_samples = []
        deleted_duplicates: set[int] = set()
        for duplicate_id, digest, source_collection, source_relpath, sha256 in duplicate_pairs:
            canonical_id = final_for_hash[digest]
            if duplicate_id == canonical_id or duplicate_id in deleted_duplicates:
                continue
            aliases = connection.execute(
                "SELECT source_collection,source_relpath FROM artifact_aliases WHERE artifact_id=?", (duplicate_id,)
            ).fetchall()
            for collection, relpath in aliases:
                connection.execute(
                    "INSERT OR IGNORE INTO artifact_aliases(artifact_id,source_collection,source_relpath) VALUES(?,?,?)",
                    (canonical_id, collection, relpath),
                )
            connection.execute("DELETE FROM artifact_aliases WHERE artifact_id=?", (duplicate_id,))
            connection.execute("DELETE FROM artifacts WHERE id=?", (duplicate_id,))
            deleted_duplicates.add(duplicate_id)
            duplicate_count += 1
            record = {
                "canonical_id": canonical_id, "removed_id": duplicate_id, "semantic_sha256": digest,
                "sha256": sha256, "source_collection": source_collection, "source_relpath": source_relpath,
                "disposition": "semantic-duplicate",
            }
            post_audit.write(json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
            if len(duplicate_samples) < 1000:
                duplicate_samples.append(record)

    rebuild_fts(connection)
    connection.execute(
        "DELETE FROM meta WHERE key IN ('nuclei_canonical_set_sha256','nuclei_native_validator_version')"
    )
    connection.commit()
    connection.execute("VACUUM")
    remaining = connection.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
    connection.close()
    report = {
        "schema": 1,
        "policy": "same-kind-same-cve-whitespace-normalized-content-sha256",
        "before": before,
        "quality_pruned": quality_pruned_count,
        "removed": duplicate_count,
        "remaining": remaining,
        "full_audit": "audit/post-build-pruned.jsonl.gz",
        "quality_pruned_samples": quality_samples,
        "duplicate_samples": duplicate_samples,
    }
    path = pack / "audit" / "deduplication.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    manifest_path = pack / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["statistics"]["materials"]["semantic_duplicates_removed"] = duplicate_count
    manifest["statistics"]["materials"]["post_build_quality_pruned"] = quality_pruned_count
    manifest["statistics"]["materials"]["final_artifacts"] = remaining
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(
        f"before={before} quality_pruned={quality_pruned_count} "
        f"duplicates_removed={duplicate_count} remaining={remaining}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
