#!/usr/bin/env python3
"""Fully validate the optional OMNI-SADA Nday data pack and its audit trail."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sqlite3
import sys
import zlib
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True

from build_nday_pack import split_cpe23
from search_nday_pack import (
    balanced_take,
    fts_plans,
    partition_cve_ids,
    query_groups,
    vulnerability_results,
)


CVE_RE = re.compile(r"CVE-(?:19|20)\d{2}-\d{4,7}")


def markdown_errors(text: str) -> list[str]:
    errors = []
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
        errors.append("unclosed-fence")
    if sum(1 for _, level in headings if level == 1) != 1:
        errors.append("h1-count")
    if any(current[1] > previous[1] + 1 for previous, current in zip(headings, headings[1:])):
        errors.append("heading-jump")
    return errors


def sha256_file(path: Path, decompress: bool = False) -> str:
    digest = hashlib.sha256()
    opener = gzip.open if decompress else open
    with opener(path, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_set_digest(rows) -> str:
    digest = hashlib.sha256()
    count = 0
    for artifact_id, content_sha256 in rows:
        digest.update(f"{artifact_id}\t{content_sha256}\n".encode("ascii"))
        count += 1
    return digest.hexdigest(), count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack-dir", type=Path, default=Path(__file__).resolve().parents[2] / "omni-sada-nday-pack")
    args = parser.parse_args()
    pack = args.pack_dir.resolve()
    errors: list[str] = []
    required = [
        pack / "PACK.md", pack / "USAGE.md", pack / "manifest.json", pack / "catalog.sqlite3",
        pack / "official" / "official-sources.json", pack / "audit" / "material-file-audit.jsonl.gz",
        pack / "audit" / "deduplication.json", pack / "audit" / "post-build-pruned.jsonl.gz",
        pack / "audit" / "nuclei-validation.json",
        pack / "audit" / "nuclei-template-canonicalization.json",
        pack / "audit" / "nuclei-template-identity.jsonl.gz",
        pack / "audit" / "nuclei-native-overrides.json",
        pack / "audit" / "upstream-text-normalization.json",
        pack / "audit" / "fingerprint-source-aliases.jsonl.gz",
    ]
    for path in required:
        if not path.exists():
            errors.append(f"MISSING: {path}")
    if errors:
        print("\n".join(errors))
        return 1

    synthetic_categories = {
        name: [{"kind": name, "id": index} for index in range(20)]
        for name in ("vulnerability", "fingerprint", "artifact")
    }
    for test_limit in range(1, 13):
        selected = balanced_take(synthetic_categories, test_limit)
        if len(selected) != test_limit:
            errors.append(
                f"BALANCED GLOBAL LIMIT: limit={test_limit} returned={len(selected)}"
            )
    expected_twelve = Counter(item["kind"] for item in balanced_take(synthetic_categories, 12))
    if expected_twelve != Counter({"vulnerability": 5, "fingerprint": 3, "artifact": 4}):
        errors.append(f"BALANCED CATEGORY QUOTAS: {dict(expected_twelve)}")
    for version_query in (
        "WebLogic 12c", "Java 8u202", "Tomcat 9", "WebLogic 12.2.1.3",
        "Spring 5.x", "Log4j 2.x", "WebLogic 12.2.x", "Spring 5.*",
    ):
        if any(name == "or-fallback" for name, _ in fts_plans(version_query)):
            errors.append(f"VERSION QUERY OR FALLBACK: {version_query}")
    for natural_query, expected_alias in (
        ("致远协同办公系统", "seeyon"),
        ("泛微协同办公平台", "weaver"),
        ("用友网络财务软件", "yonyou"),
    ):
        groups = query_groups(natural_query)
        if not any(expected_alias in group for group in groups):
            errors.append(f"CHINESE PRODUCT ALIAS: {natural_query} -> {groups}")
        if any(name == "or-fallback" for name, _ in fts_plans(natural_query)):
            errors.append(f"CHINESE PRODUCT NOISY OR FALLBACK: {natural_query}")
    if any("yonyou" in group for group in query_groups("使用友好的软件")):
        errors.append("CHINESE PRODUCT ALIAS FALSE POSITIVE: 使用友好的软件")
    if split_cpe23(r"cpe:2.3:a:toddr:xml\:\:parser:*:*:*:*:*:*:*")[4] != "xml::parser":
        errors.append("CPE 2.3 ESCAPED COLON SPLITTER")

    pack_text = (pack / "PACK.md").read_text(encoding="utf-8")
    if len(re.findall(r"(?m)^#\s+", pack_text)) != 1:
        errors.append("PACK.md must contain exactly one H1")
    usage_text = (pack / "USAGE.md").read_text(encoding="utf-8")
    if len(re.findall(r"(?m)^#\s+", usage_text)) != 1:
        errors.append("USAGE.md must contain exactly one H1")
    for marker in (
        "not-installed-reference-fallback", "--include-rejected", "--detail",
        "--native-sample", "--native-all", "--promote-baseline",
    ):
        if marker not in usage_text:
            errors.append(f"USAGE.md missing marker: {marker}")
    sibling_references = pack.parent / "omni-sada" / "references"
    if sibling_references.is_dir():
        reference_count = len(list(sibling_references.glob("*.md")))
        if f"{reference_count}个reference" not in usage_text:
            errors.append(
                f"USAGE.md reference count is stale: expected marker {reference_count}个reference"
            )
    manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    incremental_report = None
    incremental_relpath = manifest.get("last_incremental_sync")
    if incremental_relpath:
        incremental_path = pack / str(incremental_relpath)
        if not incremental_path.is_file():
            errors.append(f"INCREMENTAL AUDIT MISSING: {incremental_relpath}")
        else:
            try:
                incremental_report = json.loads(incremental_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                errors.append(f"INCREMENTAL AUDIT JSON: {exc}")
            if isinstance(incremental_report, dict):
                affected = incremental_report.get("affected_cves", [])
                pages = incremental_report.get("response_pages", [])
                if incremental_report.get("schema", 0) < 2:
                    errors.append("INCREMENTAL AUDIT SCHEMA")
                if len(affected) != incremental_report.get("unique_cves"):
                    errors.append("INCREMENTAL AUDIT CVE COUNT")
                if not pages or any(
                    not re.fullmatch(r"[0-9a-f]{64}", str(page.get("response_sha256", "")))
                    for page in pages if isinstance(page, dict)
                ):
                    errors.append("INCREMENTAL AUDIT RESPONSE HASHES")
                if any(
                    not isinstance(row, dict)
                    or not CVE_RE.fullmatch(str(row.get("cve_id", "")))
                    or not re.fullmatch(r"[0-9a-f]{64}", str(row.get("record_sha256", "")))
                    or not row.get("modified")
                    for row in affected
                ):
                    errors.append("INCREMENTAL AUDIT AFFECTED CVES")
    official = json.loads((pack / "official" / "official-sources.json").read_text(encoding="utf-8"))
    for source in official.get("sources", []):
        path = pack / source["path"]
        if not path.exists():
            errors.append(f"OFFICIAL MISSING: {source['path']}")
            continue
        if sha256_file(path) != source["sha256"]:
            errors.append(f"OFFICIAL SHA256: {source['path']}")
        expected = source.get("uncompressed_sha256")
        if expected and sha256_file(path, decompress=True) != expected:
            errors.append(f"OFFICIAL UNCOMPRESSED SHA256: {source['path']}")

    database = pack / "catalog.sqlite3"
    connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    if isinstance(incremental_report, dict):
        for row in incremental_report.get("affected_cves", []):
            stored = connection.execute(
                "SELECT modified FROM vulnerabilities WHERE cve_id=?", (row.get("cve_id"),)
            ).fetchone()
            if not stored or stored[0] != row.get("modified"):
                errors.append(f"INCREMENTAL AUDIT DB BINDING: {row.get('cve_id')}")
    for exact_cve_query in ("CVE-2021-44228", " CVE-2021-44228", "CVE-2021-44228 "):
        exact_rows, exact_plan = vulnerability_results(
            connection, exact_cve_query, limit=1, detail=False, include_rejected=False
        )
        if not exact_rows or exact_plan != ["exact-cve"]:
            errors.append(f"EXACT CVE NORMALIZATION: {exact_cve_query!r}")
    official_ids, unverified_ids = partition_cve_ids(
        connection, ["CVE-2021-44228", "CVE-2099-9999999"]
    )
    if official_ids != ["CVE-2021-44228"] or unverified_ids != ["CVE-2099-9999999"]:
        errors.append("ARTIFACT CVE OFFICIAL/UNVERIFIED PARTITION")
    quick = connection.execute("PRAGMA quick_check").fetchone()[0]
    if quick != "ok":
        errors.append(f"SQLITE: {quick}")
    foreign_key_errors = connection.execute("PRAGMA foreign_key_check").fetchall()
    if foreign_key_errors:
        errors.append(f"SQLITE FOREIGN KEYS: {len(foreign_key_errors)}")
    counts = {
        name: connection.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
        for name in (
            "sources", "vulnerabilities", "fingerprints", "fingerprint_source_aliases",
            "artifacts", "artifact_aliases", "licenses",
        )
    }
    dedupe = json.loads((pack / "audit" / "deduplication.json").read_text(encoding="utf-8"))
    nuclei_audit = json.loads((pack / "audit" / "nuclei-validation.json").read_text(encoding="utf-8"))
    canonicalization = json.loads(
        (pack / "audit" / "nuclei-template-canonicalization.json").read_text(encoding="utf-8")
    )
    native_overrides = json.loads(
        (pack / "audit" / "nuclei-native-overrides.json").read_text(encoding="utf-8")
    )
    if nuclei_audit.get("yaml_artifacts") != connection.execute(
        "SELECT COUNT(*) FROM artifacts WHERE artifact_kind='yaml-detection-template'"
    ).fetchone()[0]:
        errors.append("NUCLEI AUDIT COUNT does not match YAML artifact count")
    if sum(nuclei_audit.get("signature_inventory", {}).values()) != nuclei_audit.get("yaml_artifacts"):
        errors.append("NUCLEI SIGNATURE INVENTORY COUNT")
    identity_count = connection.execute("SELECT COUNT(*) FROM nuclei_template_identity").fetchone()[0]
    canonical_count = connection.execute(
        "SELECT COUNT(*) FROM nuclei_template_identity WHERE is_canonical=1"
    ).fetchone()[0]
    canonical_sha256, digest_count = canonical_set_digest(
        connection.execute(
            """SELECT a.id,a.sha256 FROM artifacts a
            JOIN nuclei_template_identity n ON n.artifact_id=a.id
            WHERE a.artifact_kind='yaml-detection-template' AND n.is_canonical=1
            ORDER BY a.id"""
        )
    )
    if digest_count != canonical_count:
        errors.append(
            f"NUCLEI CANONICAL DIGEST COUNT: expected={canonical_count} actual={digest_count}"
        )
    if identity_count != nuclei_audit.get("yaml_artifacts"):
        errors.append("NUCLEI IDENTITY COUNT")
    if canonical_count != canonicalization.get("canonical_searchable_ids"):
        errors.append("NUCLEI CANONICAL COUNT")
    if nuclei_audit.get("canonical_searchable_yaml") != canonical_count:
        errors.append("NUCLEI SEARCHABLE YAML COUNT")
    runtime = nuclei_audit.get("runtime_eligibility", {})
    if runtime.get("canonical_unsigned_javascript") != 3:
        errors.append("NUCLEI UNSIGNED JAVASCRIPT RUNTIME INVENTORY")
    if runtime.get("canonical_unsigned_code") != 1:
        errors.append("NUCLEI UNSIGNED CODE RUNTIME INVENTORY")
    if runtime.get("canonical_unsigned_javascript_or_code_unique_templates") != 3:
        errors.append("NUCLEI UNSIGNED RUNTIME UNIQUE INVENTORY")
    if any(item.get("reason") != "unsigned-runtime-ineligible-nuclei-v3.11+" for item in runtime.get("ineligible_templates", [])):
        errors.append("NUCLEI RUNTIME ELIGIBILITY POLICY")
    native = nuclei_audit.get("native_validation", {})
    if nuclei_audit.get("schema", 0) < 3:
        errors.append("NUCLEI AUDIT SCHEMA is older than the bound-baseline schema")
    if nuclei_audit.get("canonical_set_sha256") != canonical_sha256:
        errors.append("NUCLEI AUDIT CANONICAL SET HASH does not match current database")
    if native.get("canonical_set_sha256") != canonical_sha256:
        errors.append("NUCLEI NATIVE CANONICAL SET HASH does not match current database")
    if native.get("canonical_count") != canonical_count:
        errors.append("NUCLEI NATIVE CANONICAL COUNT does not match current database")
    if native.get("scope") != "full-canonical":
        errors.append("NUCLEI NATIVE VALIDATION is not a full canonical run")
    if not native.get("nuclei_version"):
        errors.append("NUCLEI NATIVE VALIDATOR VERSION is missing")
    meta_canonical = connection.execute(
        "SELECT value FROM meta WHERE key='nuclei_canonical_set_sha256'"
    ).fetchone()
    if not meta_canonical or meta_canonical[0] != canonical_sha256:
        errors.append("NUCLEI DATABASE META CANONICAL SET HASH")
    meta_version = connection.execute(
        "SELECT value FROM meta WHERE key='nuclei_native_validator_version'"
    ).fetchone()
    if not meta_version or meta_version[0] != native.get("nuclei_version"):
        errors.append("NUCLEI DATABASE META VALIDATOR VERSION")
    if native.get("status") != "pass" or native.get("extracted") != canonical_count:
        errors.append("NUCLEI FULL NATIVE VALIDATION did not pass for every canonical template")
    if native.get("duplicate_id_warnings") != 0:
        errors.append("NUCLEI NATIVE DUPLICATE ID WARNINGS")
    excluded_count = len(native_overrides.get("excluded_template_ids", {}))
    if canonicalization.get("unique_template_ids", 0) - canonical_count != excluded_count:
        errors.append("NUCLEI NATIVE EXCLUSION COUNT")
    if dedupe.get("remaining") != counts["artifacts"]:
        errors.append(
            f"DEDUPE COUNT: expected remaining={dedupe.get('remaining')} actual={counts['artifacts']}"
        )
    manifest_final = manifest.get("statistics", {}).get("materials", {}).get("final_artifacts")
    if manifest_final != counts["artifacts"]:
        errors.append(f"MANIFEST ARTIFACT COUNT: expected={manifest_final} actual={counts['artifacts']}")
    manifest_nvd = manifest.get("statistics", {}).get("official", {}).get("nvd_records")
    if manifest_nvd != counts["vulnerabilities"]:
        errors.append(f"MANIFEST NVD COUNT: expected={manifest_nvd} actual={counts['vulnerabilities']}")
    manifest_materials = manifest.get("statistics", {}).get("materials", {})
    if manifest_materials.get("nuclei_native_validated") != native.get("extracted"):
        errors.append(
            "MANIFEST NUCLEI NATIVE COUNT: "
            f"expected={native.get('extracted')} actual={manifest_materials.get('nuclei_native_validated')}"
        )
    if manifest_materials.get("nuclei_native_validation_status") != native.get("status"):
        errors.append("MANIFEST NUCLEI NATIVE STATUS")
    if manifest_materials.get("nuclei_native_validator_version") != native.get("nuclei_version"):
        errors.append("MANIFEST NUCLEI NATIVE VALIDATOR VERSION")
    if manifest_materials.get("nuclei_native_canonical_set_sha256") != canonical_sha256:
        errors.append("MANIFEST NUCLEI CANONICAL SET HASH")
    if manifest_materials.get("nuclei_runtime_ineligible_unsigned_js_code") != runtime.get(
        "canonical_unsigned_javascript_or_code_unique_templates"
    ):
        errors.append("MANIFEST NUCLEI RUNTIME INELIGIBLE COUNT")
    if f"Nuclei原生语法验证：{canonical_count} / pass" not in pack_text:
        errors.append("PACK.md Nuclei native validation summary is stale")
    vulnerability_rows = connection.execute(
        "SELECT cve_id,source,description,products_json,versions_json,cwes_json,cvss_json,references_json,trust_score,kev_json FROM vulnerabilities"
    )
    for cve_id, source, description, products, versions, cwes, cvss, references, trust, kev_json in vulnerability_rows:
        if not CVE_RE.fullmatch(cve_id):
            errors.append(f"CVE ID: {cve_id}")
        if source != "NVD CVE API 2.0 feed" or trust < 90:
            errors.append(f"CVE SOURCE: {cve_id}: {source}/{trust}")
        if "\ufffd" in (description or ""):
            errors.append(f"CVE ENCODING: {cve_id}")
        if "\ufffd" in (kev_json or ""):
            errors.append(f"CVE KEV ENCODING: {cve_id}")
        for field_name, value in (("products", products), ("versions", versions), ("cwes", cwes), ("cvss", cvss), ("references", references)):
            try:
                parsed = json.loads(value or "[]")
            except json.JSONDecodeError as exc:
                errors.append(f"CVE JSON: {cve_id}/{field_name}: {exc}")
                continue
            if field_name == "references" and any(
                not re.fullmatch(r"(?i)(?:https?|ftp)://\S+", url) for url in parsed
            ):
                errors.append(f"CVE REFERENCE: {cve_id}")
            if field_name == "versions":
                required_version_fields = {
                    "criteria", "vulnerable", "match_criteria_id",
                    "configuration_index", "configuration_operator", "configuration_negate",
                    "node_index", "node_operator", "node_negate",
                }
                for version in parsed:
                    if not isinstance(version, dict) or not required_version_fields <= set(version):
                        errors.append(f"CVE VERSION STRUCTURE: {cve_id}")
                        break
                    parts = split_cpe23(str(version.get("criteria") or ""))
                    if len(parts) > 5 and f"{parts[3]}:{parts[4]}" not in json.loads(products or "[]"):
                        errors.append(f"CVE CPE PRODUCT DERIVATION: {cve_id}")
                        break

    fingerprint_alias_map: dict[int, list[tuple[str, int]]] = {}
    for fingerprint_id, source_collection, occurrences in connection.execute(
        """SELECT fingerprint_id,source_collection,occurrences
        FROM fingerprint_source_aliases ORDER BY fingerprint_id,source_collection"""
    ):
        fingerprint_alias_map.setdefault(fingerprint_id, []).append((source_collection, occurrences))
    source_occurrences = sum(
        occurrences for aliases in fingerprint_alias_map.values() for _, occurrences in aliases
    )
    multi_source_fingerprints = sum(len(aliases) > 1 for aliases in fingerprint_alias_map.values())
    fingerprint_rows = connection.execute(
        "SELECT id,name,rules_json,rule_hash,quality_score,quality_grade,source_collections_json FROM fingerprints"
    )
    for fingerprint_id, name, rules_json, rule_hash, score, grade, source_collections in fingerprint_rows:
        try:
            rules = json.loads(rules_json)
        except json.JSONDecodeError as exc:
            errors.append(f"FINGERPRINT JSON: {fingerprint_id}: {exc}")
            continue
        expected_hash = hashlib.sha256((name.casefold() + "\n" + "\n".join(rules)).encode("utf-8")).hexdigest()
        if not name or re.search(r"\$\d+", name):
            errors.append(f"FINGERPRINT NAME: {fingerprint_id}: {name}")
        if "\ufffd" in name or "\ufffd" in source_collections:
            errors.append(f"FINGERPRINT ENCODING: {fingerprint_id}")
        try:
            stored_sources = sorted(json.loads(source_collections))
        except json.JSONDecodeError:
            stored_sources = []
            errors.append(f"FINGERPRINT SOURCE JSON: {fingerprint_id}")
        alias_sources = sorted(source for source, _ in fingerprint_alias_map.get(fingerprint_id, []))
        if stored_sources != alias_sources:
            errors.append(f"FINGERPRINT SOURCE BINDING: {fingerprint_id}")
        if not rules or expected_hash != rule_hash:
            errors.append(f"FINGERPRINT HASH: {fingerprint_id}")
        if any(re.search(
            r'(?i)(?:title|body|header|server|icon_hash)\s*=\s*"[^"]*"\s*'
            r'(?:title|body|header|server|icon_hash)\s*=',
            rule,
        ) for rule in rules):
            errors.append(f"FINGERPRINT ADJACENT CLAUSE: {fingerprint_id}")
        if score < 70 or grade not in ("A", "B"):
            errors.append(f"FINGERPRINT QUALITY: {fingerprint_id}: {score}/{grade}")
    manifest_fingerprints = manifest.get("statistics", {}).get("fingerprints", {})
    if manifest_fingerprints.get("source_aliases") != counts["fingerprint_source_aliases"]:
        errors.append("MANIFEST FINGERPRINT SOURCE ALIAS COUNT")
    if manifest_fingerprints.get("source_occurrences") != source_occurrences:
        errors.append("MANIFEST FINGERPRINT SOURCE OCCURRENCE COUNT")
    if manifest_fingerprints.get("multi_source") != multi_source_fingerprints:
        errors.append("MANIFEST FINGERPRINT MULTI-SOURCE COUNT")
    if source_occurrences - counts["fingerprints"] != manifest_fingerprints.get("duplicates"):
        errors.append("FINGERPRINT DUPLICATE PROVENANCE COUNT")
    bad_artifacts = connection.execute(
        "SELECT id,sha256,title,quality_score,execution_policy,content_zlib,raw_bytes,references_json,artifact_kind,license_id,source_collection,source_relpath FROM artifacts"
    ).fetchall()
    for artifact_id, stored_sha256, title, score, policy, content, raw_bytes, references, artifact_kind, license_id, source_collection, source_relpath in bad_artifacts:
        if not title:
            errors.append(f"ARTIFACT TITLE: {artifact_id}")
        if "\ufffd" in source_collection or "\ufffd" in source_relpath:
            errors.append(f"ARTIFACT METADATA ENCODING: {artifact_id}")
        if score < 75:
            errors.append(f"ARTIFACT QUALITY: {artifact_id}: {score}")
        if policy not in ("disabled-until-target-validation", "manual-review-only"):
            errors.append(f"ARTIFACT EXECUTION POLICY: {artifact_id}: {policy}")
        try:
            raw = zlib.decompress(content)
            text = raw.decode("utf-8", errors="strict")
            if len(raw) != raw_bytes:
                errors.append(f"ARTIFACT SIZE: {artifact_id}")
            if hashlib.sha256(raw).hexdigest() != stored_sha256:
                errors.append(f"ARTIFACT SHA256: {artifact_id}")
            if "\ufffd" in text:
                errors.append(f"ARTIFACT ENCODING: {artifact_id}")
            if re.search(r"(?i)(generated by hexstrike|generic web vulnerability scan|auto[- ]?generated poc)", text):
                errors.append(f"ARTIFACT GENERATED POC: {artifact_id}")
            if artifact_kind in ("yaml-detection-template", "python-poc-static") and license_id is None:
                errors.append(f"ARTIFACT LICENSE: {artifact_id}")
            if artifact_kind == "vulnerability-document":
                structure_errors = markdown_errors(text)
                if structure_errors:
                    errors.append(f"ARTIFACT MARKDOWN: {artifact_id}: {','.join(structure_errors)}")
                for match in re.finditer(r"!?\[[^\]]*\]\(([^)]+)\)", text):
                    target = match.group(1).strip().strip("<>")
                    if not re.match(r"(?i)^(?:https?://|data:|#)", target):
                        errors.append(f"ARTIFACT RELATIVE LINK: {artifact_id}: {target}")
        except Exception as exc:
            errors.append(f"ARTIFACT CONTENT: {artifact_id}: {exc}")
        try:
            urls = json.loads(references)
            if any(not re.match(r"https?://\S+", url) for url in urls):
                errors.append(f"ARTIFACT REFERENCE: {artifact_id}")
        except json.JSONDecodeError as exc:
            errors.append(f"ARTIFACT REFERENCE JSON: {artifact_id}: {exc}")
    unknown_licensed = connection.execute(
        """SELECT a.id FROM artifacts a JOIN licenses l ON l.id=a.license_id
        WHERE a.artifact_kind IN ('yaml-detection-template','python-poc-static') AND l.spdx_guess='UNKNOWN'"""
    ).fetchall()
    if unknown_licensed:
        errors.append(f"ARTIFACT UNKNOWN LICENSE: {len(unknown_licensed)}")
    for license_id, stored_sha256, compressed, source_path in connection.execute(
        "SELECT id,sha256,text_zlib,source_path FROM licenses"
    ):
        if "\ufffd" in source_path:
            errors.append(f"LICENSE PATH ENCODING: {license_id}")
        try:
            raw = zlib.decompress(compressed)
        except zlib.error as exc:
            errors.append(f"LICENSE CONTENT: {license_id}: {exc}")
            continue
        if hashlib.sha256(raw).hexdigest() != stored_sha256:
            errors.append(f"LICENSE SHA256: {license_id}")
    for table, expected in (
        ("vulnerability_fts", counts["vulnerabilities"]),
        ("fingerprint_fts", counts["fingerprints"]),
        ("artifact_fts", canonicalization.get("searchable_artifacts")),
    ):
        actual = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        if actual != expected:
            errors.append(f"FTS COUNT: {table}: expected={expected} actual={actual}")
    connection.close()

    audit_count = 0
    dispositions = Counter()
    audit_path = pack / "audit" / "material-file-audit.jsonl.gz"
    with gzip.open(audit_path, "rt", encoding="utf-8", errors="strict") as handle:
        for number, line in enumerate(handle, start=1):
            audit_count += 1
            if "\ufffd" in line:
                errors.append(f"AUDIT ENCODING: line={number}")
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"AUDIT JSON: line={number}: {exc}")
                continue
            for key in ("collection", "path", "sha256", "bytes", "disposition", "reasons"):
                if key not in row:
                    errors.append(f"AUDIT FIELD: line={number}: {key}")
            if not re.fullmatch(r"[0-9a-f]{64}", row.get("sha256", "")):
                errors.append(f"AUDIT SHA256: line={number}")
            dispositions[row.get("disposition", "missing")] += 1
    expected_audit = manifest.get("statistics", {}).get("materials", {}).get("files")
    if expected_audit != audit_count:
        errors.append(f"AUDIT COUNT: expected={expected_audit} actual={audit_count}")

    post_audit_count = 0
    post_dispositions = Counter()
    post_audit_path = pack / "audit" / "post-build-pruned.jsonl.gz"
    with gzip.open(post_audit_path, "rt", encoding="utf-8", errors="strict") as handle:
        for number, line in enumerate(handle, start=1):
            post_audit_count += 1
            if "\ufffd" in line:
                errors.append(f"POST AUDIT ENCODING: line={number}")
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"POST AUDIT JSON: line={number}: {exc}")
                continue
            disposition = row.get("disposition")
            post_dispositions[disposition or "missing"] += 1
            required_fields = {"removed_id", "sha256", "source_collection", "source_relpath", "disposition"}
            if disposition == "quality-pruned":
                required_fields.add("reason")
            elif disposition == "semantic-duplicate":
                required_fields.update(("canonical_id", "semantic_sha256"))
            else:
                errors.append(f"POST AUDIT DISPOSITION: line={number}: {disposition}")
            for key in required_fields:
                if key not in row:
                    errors.append(f"POST AUDIT FIELD: line={number}: {key}")
            if not re.fullmatch(r"[0-9a-f]{64}", row.get("sha256", "")):
                errors.append(f"POST AUDIT SHA256: line={number}")
            semantic_sha = row.get("semantic_sha256")
            if semantic_sha is not None and not re.fullmatch(r"[0-9a-f]{64}", semantic_sha):
                errors.append(f"POST AUDIT SEMANTIC SHA256: line={number}")
    expected_quality_pruned = dedupe.get("quality_pruned")
    expected_duplicates = dedupe.get("removed")
    if post_dispositions["quality-pruned"] != expected_quality_pruned:
        errors.append(
            f"POST AUDIT QUALITY COUNT: expected={expected_quality_pruned} "
            f"actual={post_dispositions['quality-pruned']}"
        )
    if post_dispositions["semantic-duplicate"] != expected_duplicates:
        errors.append(
            f"POST AUDIT DUPLICATE COUNT: expected={expected_duplicates} "
            f"actual={post_dispositions['semantic-duplicate']}"
        )
    if post_audit_count != (expected_quality_pruned or 0) + (expected_duplicates or 0):
        errors.append(
            f"POST AUDIT COUNT: expected={(expected_quality_pruned or 0) + (expected_duplicates or 0)} "
            f"actual={post_audit_count}"
        )

    identity_audit_count = 0
    identity_connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    identity_expected = iter(identity_connection.execute(
        """SELECT a.id,n.template_id,n.canonical_artifact_id,n.is_canonical,a.sha256
        FROM nuclei_template_identity n JOIN artifacts a ON a.id=n.artifact_id
        ORDER BY a.id"""
    ))
    with gzip.open(pack / "audit" / "nuclei-template-identity.jsonl.gz", "rt", encoding="utf-8", errors="strict") as handle:
        for number, line in enumerate(handle, start=1):
            identity_audit_count += 1
            if "\ufffd" in line:
                errors.append(f"NUCLEI ID AUDIT ENCODING: line={number}")
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"NUCLEI ID AUDIT JSON: line={number}: {exc}")
                continue
            for key in ("artifact_id", "template_id", "canonical_artifact_id", "is_canonical", "sha256", "disposition"):
                if key not in row:
                    errors.append(f"NUCLEI ID AUDIT FIELD: line={number}: {key}")
            if not re.fullmatch(r"[0-9a-f]{64}", row.get("sha256", "")):
                errors.append(f"NUCLEI ID AUDIT SHA256: line={number}")
            expected = next(identity_expected, None)
            actual = (
                row.get("artifact_id"), row.get("template_id"), row.get("canonical_artifact_id"),
                int(bool(row.get("is_canonical"))), row.get("sha256"),
            )
            if expected != actual:
                errors.append(f"NUCLEI ID AUDIT DB BINDING: line={number}")
    if next(identity_expected, None) is not None:
        errors.append("NUCLEI ID AUDIT DB BINDING: database has additional rows")
    identity_connection.close()
    if identity_audit_count != identity_count:
        errors.append(f"NUCLEI ID AUDIT COUNT: expected={identity_count} actual={identity_audit_count}")

    fingerprint_audit_count = 0
    fingerprint_connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    fingerprint_expected = iter(fingerprint_connection.execute(
        "SELECT id,name,rule_hash,source_collections_json FROM fingerprints ORDER BY id"
    ))
    with gzip.open(
        pack / "audit" / "fingerprint-source-aliases.jsonl.gz",
        "rt", encoding="utf-8", errors="strict",
    ) as handle:
        for number, line in enumerate(handle, start=1):
            fingerprint_audit_count += 1
            if "\ufffd" in line:
                errors.append(f"FINGERPRINT AUDIT ENCODING: line={number}")
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"FINGERPRINT AUDIT JSON: line={number}: {exc}")
                continue
            expected = next(fingerprint_expected, None)
            if expected is None:
                errors.append(f"FINGERPRINT AUDIT EXTRA ROW: line={number}")
                continue
            fingerprint_id, name, rule_hash, sources_json = expected
            aliases = [
                {"source_collection": source, "occurrences": occurrences}
                for source, occurrences in fingerprint_alias_map.get(fingerprint_id, [])
            ]
            actual = (
                row.get("fingerprint_id"), row.get("name"), row.get("rule_hash"),
                row.get("source_collections"), row.get("source_aliases"),
            )
            expected_record = (
                fingerprint_id, name, rule_hash, json.loads(sources_json), aliases,
            )
            if actual != expected_record:
                errors.append(f"FINGERPRINT AUDIT DB BINDING: line={number}")
    if next(fingerprint_expected, None) is not None:
        errors.append("FINGERPRINT AUDIT DB BINDING: database has additional rows")
    fingerprint_connection.close()
    if fingerprint_audit_count != counts["fingerprints"]:
        errors.append(
            f"FINGERPRINT AUDIT COUNT: expected={counts['fingerprints']} actual={fingerprint_audit_count}"
        )

    print(f"pack={pack}")
    print("counts=" + json.dumps(counts, ensure_ascii=False, sort_keys=True))
    print(f"audit_files={audit_count} dispositions={dict(dispositions)}")
    print(f"post_audit_files={post_audit_count} dispositions={dict(post_dispositions)}")
    print(f"nuclei_identity_audit={identity_audit_count} canonical={canonical_count}")
    print(
        f"fingerprint_source_audit={fingerprint_audit_count} "
        f"aliases={counts['fingerprint_source_aliases']} occurrences={source_occurrences}"
    )
    print(f"errors={len(errors)}")
    for error in errors[:200]:
        print("ERROR " + error)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
