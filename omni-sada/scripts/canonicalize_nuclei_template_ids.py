#!/usr/bin/env python3
"""Canonicalize duplicate Nuclei template IDs for search while retaining every stored variant."""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sqlite3
import zlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


ID_RE = re.compile(rb"(?mi)^\s*id\s*:\s*['\"]?([^'\"#\r\n]+)")


def score(row: tuple, raw: bytes) -> int:
    _, quality, provenance, cves_json, references_json, signals_json, *_ = row
    signals = set(json.loads(signals_json)); cves = json.loads(cves_json); references = json.loads(references_json)
    return (
        (1_000_000 if b"# digest:" in raw else 0)
        + quality * 10_000 + provenance * 100
        + (5_000 if "strong-response-matcher" in signals else 0)
        + (3_000 if "official-cve-present" in signals else 0)
        + min(len(cves), 20) * 100 + min(len(references), 20) * 10
    )


def rebuild_fts(connection: sqlite3.Connection) -> int:
    connection.execute("DROP TABLE artifact_fts")
    connection.execute("CREATE VIRTUAL TABLE artifact_fts USING fts5(title,cves,product,vulnerability_type,body,content='')")
    rows = connection.execute(
        """SELECT a.id,a.title,a.cve_ids_json,a.product,a.vulnerability_type,a.content_zlib
        FROM artifacts a LEFT JOIN nuclei_template_identity n ON n.artifact_id=a.id
        WHERE a.artifact_kind!='yaml-detection-template' OR n.is_canonical=1"""
    )
    count = 0
    for artifact_id, title, cves, product, vulnerability_type, content in rows:
        body = zlib.decompress(content).decode("utf-8", errors="strict")[:100_000]
        connection.execute(
            "INSERT INTO artifact_fts(rowid,title,cves,product,vulnerability_type,body) VALUES(?,?,?,?,?,?)",
            (artifact_id, title, " ".join(json.loads(cves)), product or "", vulnerability_type or "", body),
        )
        count += 1
        if count % 25000 == 0:
            print(f"canonical fts rebuild={count}", flush=True)
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack-dir", type=Path, default=Path(__file__).resolve().parents[2] / "omni-sada-nday-pack")
    args = parser.parse_args()
    pack = args.pack_dir.resolve(); database = pack / "catalog.sqlite3"
    if not database.exists():
        parser.error(f"Nday pack not found: {database}")
    connection = sqlite3.connect(database)
    override_path = pack / "audit" / "nuclei-native-overrides.json"
    overrides = json.loads(override_path.read_text(encoding="utf-8")) if override_path.exists() else {}
    preferred = {str(key).casefold(): int(value) for key, value in overrides.get("preferred_artifacts", {}).items()}
    excluded = {str(key).casefold(): str(value) for key, value in overrides.get("excluded_template_ids", {}).items()}
    query = """SELECT id,quality_score,provenance_score,cve_ids_json,references_json,signals_json,
    sha256,source_collection,source_relpath,content_zlib FROM artifacts
    WHERE artifact_kind='yaml-detection-template' ORDER BY id"""
    canonical: dict[str, tuple[int, int]] = {}
    rows_seen = 0
    for row in connection.execute(query):
        raw = zlib.decompress(row[9]); match = ID_RE.search(raw)
        if not match:
            continue
        template_id = match.group(1).decode("utf-8", errors="strict").strip().casefold()
        candidate = (score(row, raw), -row[0])
        current = canonical.get(template_id)
        if current is None or candidate > (current[1], -current[0]):
            canonical[template_id] = (row[0], candidate[0])
        rows_seen += 1
    for template_id, artifact_id in preferred.items():
        actual = connection.execute(
            """SELECT 1 FROM artifacts a WHERE a.id=? AND a.artifact_kind='yaml-detection-template'""",
            (artifact_id,),
        ).fetchone()
        if template_id not in canonical or not actual:
            raise ValueError(f"invalid Nuclei preferred artifact override: {template_id}={artifact_id}")
        canonical[template_id] = (artifact_id, canonical[template_id][1])
    connection.execute("DROP TABLE IF EXISTS nuclei_template_identity")
    connection.executescript(
        """CREATE TABLE nuclei_template_identity(
        artifact_id INTEGER PRIMARY KEY, template_id TEXT NOT NULL, canonical_artifact_id INTEGER NOT NULL,
        is_canonical INTEGER NOT NULL, selection_score INTEGER NOT NULL,
        FOREIGN KEY(artifact_id) REFERENCES artifacts(id), FOREIGN KEY(canonical_artifact_id) REFERENCES artifacts(id));
        CREATE INDEX idx_nuclei_template_identity_template_id ON nuclei_template_identity(template_id);
        CREATE INDEX idx_nuclei_template_identity_canonical ON nuclei_template_identity(canonical_artifact_id,is_canonical);"""
    )
    audit_path = pack / "audit" / "nuclei-template-identity.jsonl.gz"
    duplicate_groups = Counter(); duplicate_rows = 0
    with gzip.open(audit_path, "wt", encoding="utf-8", newline="\n", compresslevel=9) as audit:
        for row in connection.execute(query):
            raw = zlib.decompress(row[9]); match = ID_RE.search(raw)
            if not match:
                continue
            template_id = match.group(1).decode("utf-8", errors="strict").strip().casefold()
            canonical_id, canonical_score = canonical[template_id]
            is_canonical = int(row[0] == canonical_id and template_id not in excluded)
            connection.execute(
                "INSERT INTO nuclei_template_identity VALUES(?,?,?,?,?)",
                (row[0], template_id, canonical_id, is_canonical, canonical_score),
            )
            if row[0] != canonical_id:
                duplicate_groups[template_id] += 1; duplicate_rows += 1
            audit.write(json.dumps({
                "artifact_id": row[0], "template_id": template_id, "canonical_artifact_id": canonical_id,
                "is_canonical": bool(is_canonical), "sha256": row[6], "source_collection": row[7],
                "source_relpath": row[8], "disposition": (
                    "canonical" if is_canonical else
                    "retained-native-invalid-not-default-search" if template_id in excluded else
                    "retained-variant-not-default-search"
                ),
            }, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    searchable = rebuild_fts(connection)
    connection.execute(
        "DELETE FROM meta WHERE key IN ('nuclei_canonical_set_sha256','nuclei_native_validator_version')"
    )
    connection.commit()
    total_artifacts = connection.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
    connection.close()
    report = {
        "schema": 1, "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "policy": "one-best-template-per-casefolded-id-in-default-search; all variants retained",
        "yaml_rows": rows_seen, "unique_template_ids": len(canonical),
        "canonical_searchable_ids": len(canonical) - len(set(canonical) & set(excluded)),
        "duplicate_groups": len(duplicate_groups), "retained_variants": duplicate_rows,
        "searchable_artifacts": searchable, "stored_artifacts": total_artifacts,
        "full_audit": "audit/nuclei-template-identity.jsonl.gz",
        "duplicate_samples": dict(duplicate_groups.most_common(1000)),
    }
    report_path = pack / "audit" / "nuclei-template-canonicalization.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    manifest_path = pack / "manifest.json"; manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["statistics"]["materials"]["nuclei_unique_template_ids"] = len(canonical)
    manifest["statistics"]["materials"]["nuclei_searchable_template_ids"] = report["canonical_searchable_ids"]
    manifest["statistics"]["materials"]["nuclei_retained_variants"] = duplicate_rows
    manifest["statistics"]["materials"]["searchable_artifacts"] = searchable
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: report[k] for k in ("yaml_rows", "unique_template_ids", "canonical_searchable_ids", "duplicate_groups", "retained_variants", "searchable_artifacts", "stored_artifacts")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
