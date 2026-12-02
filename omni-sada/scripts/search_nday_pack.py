#!/usr/bin/env python3
"""Search the optional OMNI-SADA Nday pack without executing stored content."""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import zlib
from pathlib import Path


TOKEN_RE = re.compile(r"CVE-(?:19|20)\d{2}-\d{4,7}|[A-Za-z0-9_.+#/*-]+|[\u3400-\u9fff]{2,}", re.I)
VERSION_TOKEN_RE = re.compile(
    r"(?ix)^v?(?:"
    r"\d+(?:\.(?:\d+|x|\*)){1,5}(?:[-+_][a-z0-9._-]+)?"
    r"|\d+(?:u\d+|c\d*|r\d+|sp\d+|ga|lts)"
    r"|\d+"
    r")$"
)
FALLBACK_REFERENCES = [
    "references/direction-nday-index.md",
    "references/direction-nday-expanded.md",
    "references/direction-vuln-database.md",
    "references/direction-poc-lab.md",
]
PRODUCT_ALIASES = {
    "致远": ("致远", "seeyon"),
    "致远oa": ("致远", "seeyon"),
    "seeyon": ("致远", "seeyon"),
    "通达": ("通达", "tongda"),
    "通达oa": ("通达", "tongda"),
    "tongda": ("通达", "tongda"),
    "泛微": ("泛微", "weaver", "ecology", "e-office"),
    "泛微oa": ("泛微", "weaver", "ecology", "e-office"),
    "weaver": ("泛微", "weaver", "ecology", "e-office"),
    "用友": ("用友", "yonyou", "ufida"),
    "yonyou": ("用友", "yonyou", "ufida"),
    "金蝶": ("金蝶", "kingdee"),
    "kingdee": ("金蝶", "kingdee"),
    "若依": ("若依", "ruoyi"),
    "ruoyi": ("若依", "ruoyi"),
}
GENERIC_PRODUCT_TOKENS = {
    "oa", "系统", "平台", "软件", "应用", "漏洞", "漏洞库", "组件",
    "协同办公系统", "协同办公平台", "办公系统", "办公平台", "财务软件", "网络财务软件",
}
CHINESE_ALIAS_KEYS = tuple(
    key for key in PRODUCT_ALIASES if re.fullmatch(r"[\u3400-\u9fff]+", key)
)


def configure_output() -> None:
    """Never crash on Windows consoles whose active code page cannot encode Chinese."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="backslashreplace")


def quote_fts(token: str) -> str:
    return '"' + token.replace('"', '""') + '"'


def query_groups(value: str) -> list[tuple[str, ...]]:
    raw = list(dict.fromkeys(token.casefold() for token in TOKEN_RE.findall(value)))
    embedded_products = {
        token: tuple(key for key in CHINESE_ALIAS_KEYS if token.startswith(key))
        for token in raw
        if re.fullmatch(r"[\u3400-\u9fff]+", token)
    }
    has_specific_product = any(token in PRODUCT_ALIASES for token in raw) or any(embedded_products.values())
    groups: list[tuple[str, ...]] = []
    for token in raw:
        if has_specific_product and token in GENERIC_PRODUCT_TOKENS:
            continue
        product_keys = embedded_products.get(token, ())
        if product_keys and token not in PRODUCT_ALIASES:
            # Chinese tokenizers often return the entire phrase (for example
            # “致远协同办公系统”).  Preserve the known vendor and discard the
            # unstructured generic suffix rather than broadening to noisy OR.
            for key in product_keys:
                group = tuple(dict.fromkeys(alias.casefold() for alias in PRODUCT_ALIASES[key]))
                if group not in groups:
                    groups.append(group)
            continue
        aliases = PRODUCT_ALIASES.get(token, (token,))
        group = tuple(dict.fromkeys(alias.casefold() for alias in aliases))
        if group not in groups:
            groups.append(group)
    return groups


def fts_plans(value: str) -> list[tuple[str, str]]:
    """Return strict-to-broad FTS5 plans; versioned queries never use noisy OR fallback."""
    groups = query_groups(value)
    if not groups:
        return []
    group_expr = [
        quote_fts(group[0]) if len(group) == 1 else "(" + " OR ".join(quote_fts(item) for item in group) + ")"
        for group in groups
    ]
    plans: list[tuple[str, str]] = []
    if len(groups) > 1 and all(len(group) == 1 for group in groups):
        plans.append(("exact-phrase", quote_fts(" ".join(group[0] for group in groups))))
    plans.append(("and-alias", " AND ".join(group_expr)))
    contains_version = any(VERSION_TOKEN_RE.match(token) for group in groups for token in group)
    if len(groups) > 1 and not contains_version:
        plans.append(("or-fallback", " OR ".join(group_expr)))
    return list(dict.fromkeys(plans))


def locate_pack(script: Path) -> Path:
    return script.resolve().parents[2] / "omni-sada-nday-pack"


def compact(values: list, limit: int) -> tuple[list, int]:
    return values[:limit], max(0, len(values) - limit)


def run_ranked_fts(
    connection: sqlite3.Connection,
    table: str,
    sql: str,
    query: str,
    parameters: tuple,
    limit: int,
) -> tuple[list[sqlite3.Row], list[str]]:
    if table not in {"vulnerability_fts", "fingerprint_fts", "artifact_fts"}:
        raise ValueError(f"unsupported FTS table: {table}")
    rows: list[sqlite3.Row] = []
    seen: set[object] = set()
    used: list[str] = []
    for strategy, expression in fts_plans(query):
        fetched = connection.execute(sql, (expression, *parameters, max(limit * 2, limit))).fetchall()
        if fetched:
            used.append(strategy)
        for row in fetched:
            identity = row[0]
            if identity not in seen:
                seen.add(identity)
                rows.append(row)
            if len(rows) >= limit:
                break
        if len(rows) >= limit:
            break
    return rows[:limit], used


def vulnerability_results(
    connection: sqlite3.Connection, query: str, limit: int, detail: bool, include_rejected: bool
) -> tuple[list[dict], list[str]]:
    exact = re.fullmatch(r"(?i)CVE-(?:19|20)\d{2}-\d{4,7}", query.strip())
    status_clause = "" if include_rejected else " AND v.status!='Rejected'"
    if exact:
        rows = connection.execute(
            "SELECT v.*, 0.0 AS relevance FROM vulnerabilities v WHERE v.cve_id=?" + status_clause,
            (query.strip().upper(),),
        ).fetchall()
        strategies = ["exact-cve"]
    else:
        sql = f"""SELECT v.*, bm25(vulnerability_fts, 8.0, 5.0, 2.0, 1.0) AS relevance
            FROM vulnerability_fts f JOIN vulnerabilities v ON v.rowid=f.rowid
            WHERE vulnerability_fts MATCH ? {status_clause}
            ORDER BY relevance ASC, v.kev DESC, COALESCE(v.epss,0) DESC, v.trust_score DESC LIMIT ?"""
        rows, strategies = run_ranked_fts(connection, "vulnerability_fts", sql, query, (), limit)
    results = []
    for row in rows[:limit]:
        products = json.loads(row[6] or "[]")
        versions = json.loads(row[7] or "[]")
        cwes = json.loads(row[8] or "[]")
        cvss = json.loads(row[9] or "[]")
        references = json.loads(row[10] or "[]")
        product_view, products_omitted = compact(products, 12)
        reference_view, references_omitted = compact(references, 8)
        cvss_scores = [item for item in cvss if isinstance(item.get("score"), (int, float))]
        best_cvss = max(cvss_scores, key=lambda item: item["score"], default=None)
        description = row[5] or ""
        results.append({
            "kind": "official-vulnerability", "cve_id": row[0], "source": row[1], "status": row[2],
            "published": row[3], "modified": row[4],
            "description": description if detail or len(description) <= 1000 else description[:1000] + "…",
            "products": products if detail else product_view,
            "products_omitted": 0 if detail else products_omitted,
            "affected_version_rules": versions if detail else len(versions),
            "cwes": cwes, "cvss": cvss if detail else best_cvss,
            "references": references if detail else reference_view,
            "references_omitted": 0 if detail else references_omitted,
            "kev": bool(row[11]), "kev_data": json.loads(row[12]) if row[12] else None,
            "epss": row[13], "epss_percentile": row[14], "trust_score": row[15],
            "evidence_state": "rejected-record-for-audit-only" if row[2] == "Rejected" else "official-candidate-requires-target-validation",
        })
    return results, strategies


def fingerprint_results(
    connection: sqlite3.Connection, query: str, limit: int, detail: bool
) -> tuple[list[dict], list[str]]:
    sql = """SELECT p.*, bm25(fingerprint_fts, 6.0, 3.0, 2.0) AS relevance
        FROM fingerprint_fts f JOIN fingerprints p ON p.id=f.rowid
        WHERE fingerprint_fts MATCH ?
        ORDER BY relevance ASC, p.quality_score DESC, p.name LIMIT ?"""
    rows, strategies = run_ranked_fts(connection, "fingerprint_fts", sql, query, (), limit)
    results = []
    for row in rows:
        rules = json.loads(row[3])
        rule_view, omitted = compact(rules, 12)
        results.append({
            "kind": "fingerprint", "id": row[0], "name": row[1], "fingerprint_type": row[2],
            "rules": rules if detail else rule_view, "rules_omitted": 0 if detail else omitted,
            "rule_hash": row[4], "source_collections": json.loads(row[5]),
            "quality_score": row[6], "quality_grade": row[7],
            "evidence_state": "fingerprint-candidate-requires-live-match",
        })
    return results, strategies


def load_nuclei_audit(pack_dir: Path, connection: sqlite3.Connection | None = None) -> dict:
    path = pack_dir / "audit" / "nuclei-validation.json"
    try:
        audit = json.loads(path.read_text(encoding="utf-8"))
        if connection is not None:
            row = connection.execute(
                "SELECT value FROM meta WHERE key='nuclei_canonical_set_sha256'"
            ).fetchone()
            audit["_database_canonical_set_sha256"] = row[0] if row else None
        return audit
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}


def native_baseline_is_bound(audit: dict) -> bool:
    native = audit.get("native_validation", {})
    canonical_hash = audit.get("canonical_set_sha256")
    canonical_count = audit.get("canonical_searchable_yaml")
    return bool(
        audit.get("schema", 0) >= 3
        and re.fullmatch(r"[0-9a-f]{64}", str(canonical_hash or ""))
        and audit.get("_database_canonical_set_sha256") == canonical_hash
        and native.get("canonical_set_sha256") == canonical_hash
        and native.get("canonical_count") == canonical_count
        and native.get("scope") == "full-canonical"
        and native.get("status") == "pass"
        and native.get("requested") == canonical_count
        and native.get("extracted") == canonical_count
        and native.get("nuclei_version")
    )


def artifact_assurance(
    kind: str, cves: list[str], references: list[str], signals: list[str], raw: bytes, nuclei_audit: dict
) -> dict:
    signal_set = set(signals)
    signed = bool(re.search(rb"(?m)^#\s*digest:\s*\S+", raw))
    signature = "embedded-digest" if signed else "unsigned-or-unverified"
    protocols = []
    if re.search(rb"(?m)^\s*javascript\s*:", raw):
        protocols.append("javascript")
    if re.search(rb"(?m)^\s*code\s*:", raw):
        protocols.append("code")
    if not protocols:
        protocols.append("request")
    native_state = (
        "pass-full-canonical-set"
        if kind == "yaml-detection-template" and native_baseline_is_bound(nuclei_audit)
        else "not-run-or-not-applicable"
    )
    if kind == "vulnerability-document":
        state = "documentation-only"
    elif kind == "python-poc-static":
        state = "manual-review-required"
    elif cves and references and {"official-cve-present", "strong-response-matcher"} <= signal_set:
        state = "static-high-confidence-not-executed"
    else:
        state = "static-detection-only-not-executed"
    runtime_eligible = not (
        kind == "yaml-detection-template" and {"javascript", "code"}.intersection(protocols) and not signed
    )
    runtime_reason = (
        "unsigned-runtime-ineligible-nuclei-v3.11+"
        if not runtime_eligible else "eligible-only-after-scope-product-and-version-validation"
    )
    return {
        "state": state,
        "native_syntax_validation": native_state,
        "signature_state": signature,
        "protocols": protocols,
        "runtime_eligible": runtime_eligible,
        "runtime_reason": runtime_reason,
        "lab_validation": "not-run",
        "target_validation": "required",
        "default_execution": "prohibited" if not runtime_eligible else "never-automatic",
    }


def partition_cve_ids(
    connection: sqlite3.Connection,
    cves: list[str],
    cache: dict[str, bool] | None = None,
) -> tuple[list[str], list[str]]:
    """Separate source-extracted CVE-like IDs from IDs present in the official snapshot."""
    cache = cache if cache is not None else {}
    official: list[str] = []
    unverified: list[str] = []
    for raw_cve in cves:
        cve = str(raw_cve).strip().upper()
        if not cve:
            continue
        if cve not in cache:
            cache[cve] = connection.execute(
                "SELECT 1 FROM vulnerabilities WHERE cve_id=?", (cve,)
            ).fetchone() is not None
        (official if cache[cve] else unverified).append(cve)
    return official, unverified


def artifact_results(
    connection: sqlite3.Connection, query: str, limit: int, include_content: bool, detail: bool,
    min_quality: int, nuclei_audit: dict,
) -> tuple[list[dict], list[str]]:
    sql = """SELECT a.*, bm25(artifact_fts, 8.0, 5.0, 3.0, 2.0) AS relevance
        FROM artifact_fts f JOIN artifacts a ON a.id=f.rowid
        WHERE artifact_fts MATCH ? AND a.quality_score>=?
        ORDER BY relevance ASC, a.quality_score DESC, a.provenance_score DESC, a.title LIMIT ?"""
    rows, strategies = run_ranked_fts(connection, "artifact_fts", sql, query, (min_quality,), limit)
    identity_available = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='nuclei_template_identity'"
    ).fetchone() is not None
    results = []
    cve_presence_cache: dict[str, bool] = {}
    for row in rows:
        cves = json.loads(row[4]); signals = json.loads(row[18]); references = json.loads(row[19])
        official_cves, unverified_cves = partition_cve_ids(
            connection, cves, cve_presence_cache
        )
        raw = zlib.decompress(row[17])
        reference_view, omitted = compact(references, 8)
        result = {
            "kind": row[2], "id": row[0], "sha256": row[1], "title": row[3], "cve_ids": cves,
            "official_cve_ids": official_cves, "unverified_cve_ids": unverified_cves,
            "product": row[5], "vulnerability_type": row[6], "severity": row[7],
            "source_collection": row[8], "source_relpath": row[9], "license_id": row[10],
            "provenance_score": row[11], "quality_score": row[12], "quality_grade": row[13],
            "execution_policy": row[14], "raw_bytes": row[15], "content_encoding": row[16],
            "signals": signals, "references": references if detail else reference_view,
            "references_omitted": 0 if detail else omitted,
            "assurance": artifact_assurance(
                row[2], official_cves, references, signals, raw, nuclei_audit
            ),
        }
        if row[10] is not None:
            license_row = connection.execute(
                "SELECT spdx_guess,sha256 FROM licenses WHERE id=?", (row[10],)
            ).fetchone()
            if license_row:
                result["license"] = {
                    "id": row[10], "spdx_guess": license_row[0], "text_sha256": license_row[1]
                }
        if identity_available and row[2] == "yaml-detection-template":
            identity = connection.execute(
                """SELECT n.template_id,
                (SELECT COUNT(*) FROM nuclei_template_identity x WHERE x.template_id=n.template_id)
                FROM nuclei_template_identity n WHERE n.artifact_id=?""", (row[0],)
            ).fetchone()
            if identity:
                result["template_id"] = identity[0]
                result["retained_variant_count"] = identity[1] - 1
        if include_content:
            result["content"] = raw.decode("utf-8", errors="strict")
        results.append(result)
    return results, strategies


def balanced_take(categories: dict[str, list[dict]], limit: int) -> list[dict]:
    names = ("vulnerability", "fingerprint", "artifact")
    weights = {"vulnerability": 0.42, "fingerprint": 0.25, "artifact": 0.33}
    available = [name for name in names if categories.get(name)]
    if limit <= 0 or not available:
        return []
    quotas = {name: 0 for name in names}
    if limit < len(available):
        for name in sorted(available, key=lambda item: (-weights[item], names.index(item)))[:limit]:
            quotas[name] = 1
    else:
        for name in available:
            quotas[name] = 1
        remaining = limit - len(available)
        total_weight = sum(weights[name] for name in available)
        raw_extras = {name: remaining * weights[name] / total_weight for name in available}
        for name in available:
            quotas[name] += int(raw_extras[name])
        unassigned = limit - sum(quotas.values())
        for name in sorted(
            available,
            key=lambda item: (-(raw_extras[item] - int(raw_extras[item])), names.index(item)),
        )[:unassigned]:
            quotas[name] += 1
    selected: list[dict] = []
    used = {name: 0 for name in names}
    for name in names:
        take = min(quotas[name], len(categories[name]))
        selected.extend(categories[name][:take])
        used[name] = take
    while len(selected) < limit:
        progressed = False
        for name in names:
            if used[name] < len(categories[name]):
                selected.append(categories[name][used[name]])
                used[name] += 1
                progressed = True
                if len(selected) >= limit:
                    break
        if not progressed:
            break
    return selected[:limit]


def render_markdown(payload: dict) -> str:
    lines = [
        f"# OMNI-SADA Nday 检索：{payload['query']}", "",
        f"- 数据包：{payload['pack_status']}", f"- 结果：{payload['count']}",
    ]
    if payload.get("query_plan"):
        lines.append(f"- 查询策略：{json.dumps(payload['query_plan'], ensure_ascii=False)}")
    if payload.get("fallback_references"):
        lines.extend(["", "## 回退知识库", *[f"- `{item}`" for item in payload["fallback_references"]]])
    for index, row in enumerate(payload.get("results", []), 1):
        title = row.get("cve_id") or row.get("name") or row.get("title") or row["kind"]
        lines.extend(["", f"## {index}. {title}", f"- 类型：{row['kind']}"])
        for key in ("status", "kev", "epss", "quality_score", "evidence_state", "execution_policy"):
            if key in row:
                lines.append(f"- {key}：{row[key]}")
        if row.get("assurance"):
            lines.append(f"- assurance：{row['assurance']['state']}")
            lines.append(f"- runtime：{row['assurance']['runtime_reason']}")
        if row.get("description"):
            lines.append(f"- 摘要：{row['description'][:600]}")
    return "\n".join(lines) + "\n"


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query")
    parser.add_argument("--pack-dir", type=Path, default=locate_pack(Path(__file__)))
    parser.add_argument("--type", choices=("all", "vulnerability", "fingerprint", "artifact"), default="all")
    parser.add_argument("--limit", type=int, default=12, help="Global result limit; all-mode reserves category quotas")
    parser.add_argument("--min-quality", type=int, default=75)
    parser.add_argument(
        "--detail", action="store_true",
        help="Include stored version candidates (with NVD grouping metadata), rule and reference arrays",
    )
    parser.add_argument("--include-content", action="store_true", help="Return stored text; never executes it")
    parser.add_argument("--include-rejected", action="store_true", help="Include NVD records with Rejected status")
    parser.add_argument("--require-pack", action="store_true", help="Fail instead of using the reference fallback")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.limit < 1 or args.limit > 200:
        parser.error("--limit must be between 1 and 200")
    if args.min_quality < 75 or args.min_quality > 100:
        parser.error("--min-quality must be between 75 and 100")
    database = args.pack_dir.resolve() / "catalog.sqlite3"
    if not database.exists():
        if args.require_pack:
            parser.error(f"Nday pack not found: {database}")
        payload = {
            "schema": 2, "query": args.query, "pack_status": "not-installed-reference-fallback", "count": 0,
            "result_counts": {"vulnerability": 0, "fingerprint": 0, "artifact": 0},
            "query_plan": {},
            "policy": "optional pack absent; continue skill workflow with bundled references",
            "fallback_references": FALLBACK_REFERENCES, "results": [],
        }
    else:
        try:
            connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
            connection.row_factory = sqlite3.Row
            fetch_limit = min(200, max(args.limit * 4, args.limit))
            categories: dict[str, list[dict]] = {"vulnerability": [], "fingerprint": [], "artifact": []}
            query_plan: dict[str, list[str]] = {}
            if args.type in ("all", "vulnerability"):
                categories["vulnerability"], query_plan["vulnerability"] = vulnerability_results(
                    connection, args.query, fetch_limit, args.detail, args.include_rejected
                )
            if args.type in ("all", "fingerprint"):
                categories["fingerprint"], query_plan["fingerprint"] = fingerprint_results(
                    connection, args.query, fetch_limit, args.detail
                )
            nuclei_audit = load_nuclei_audit(args.pack_dir.resolve(), connection)
            if args.type in ("all", "artifact"):
                categories["artifact"], query_plan["artifact"] = artifact_results(
                    connection, args.query, fetch_limit, args.include_content, args.detail,
                    args.min_quality, nuclei_audit,
                )
            connection.close()
            results = (
                balanced_take(categories, args.limit)
                if args.type == "all" else categories[args.type][:args.limit]
            )
            payload = {
                "schema": 2, "query": args.query, "pack_status": "available", "count": len(results),
                "result_counts": {
                    name: sum(1 for row in results if (
                        (name == "vulnerability" and row["kind"] == "official-vulnerability") or
                        (name == "fingerprint" and row["kind"] == "fingerprint") or
                        (name == "artifact" and row["kind"] not in {"official-vulnerability", "fingerprint"})
                    )) for name in categories
                },
                "query_plan": query_plan,
                "policy": (
                    "BM25 phrase/AND first, alias-aware controlled OR fallback (disabled for versioned queries), category quotas, Rejected explicitly included; "
                    "stored content is never automatically executed"
                    if args.include_rejected else
                    "BM25 phrase/AND first, alias-aware controlled OR fallback (disabled for versioned queries), category quotas, Rejected hidden; "
                    "stored content is never automatically executed"
                ),
                "fallback_references": [], "results": results,
            }
        except (sqlite3.Error, OSError, UnicodeError, zlib.error, json.JSONDecodeError) as exc:
            if args.require_pack:
                parser.error(f"Nday pack cannot be read: {exc}")
            payload = {
                "schema": 2, "query": args.query, "pack_status": "unreadable-reference-fallback", "count": 0,
                "result_counts": {"vulnerability": 0, "fingerprint": 0, "artifact": 0},
                "query_plan": {}, "error": f"{type(exc).__name__}: {exc}",
                "policy": "optional pack unreadable; continue skill workflow with bundled references",
                "fallback_references": FALLBACK_REFERENCES, "results": [],
            }
    rendered = render_markdown(payload) if args.format == "markdown" else json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        print(args.output)
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
