#!/usr/bin/env python3
"""Validate the portable OMNI-SADA Agent Skill using only Python's standard library."""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path


NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
REF_RE = re.compile(r"references/([A-Za-z0-9._-]+\.md)")
LOCAL_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+\.md(?:#[^)]*)?)\)")
OLD_TERMS = ("ZCMSS", "websec-audit", "自动化渗透测试审计")
MOJIBAKE_MARKERS = (
    "\u5bb8\u63d2\u608e\u9a9e\u8dfa\u57cc\u93c8\ue101\u6783\u5997?",
    "\u93c8\ue101\u6783\u5997?",
    "\ufffd",
)
PRIVATE_USE_RE = re.compile(r"[\ue000-\uf8ff]")
LEGACY_CORE_ROUND_RE = re.compile(r"(?i)(三轮(?:深入|深挖|深度|复核|发现)|web-three-round)")
UPSTREAM_PREFIX = "（上游路径："
UPSTREAM_RE = re.compile(r"（上游路径：`[^`]+`）")
LEFTOVER_UPSTREAM_BRACKET_RE = re.compile(r"\[[^\]\r\n]+（上游路径：")
SKILL_CAPABILITY_MARKERS = (
    "## 行为准则",
    "26. **AI驱动渗透与逆向辅助**",
    "### 目标类型 A：Web 网站 URL",
    "### 目标类型 B：微信小程序反编译文件夹",
    "### 目标类型 C：源码白盒审计",
    "### 目标类型 D：SRC赏金漏洞挖掘",
    "### 扩展目标类型 E：全方向安全能力储备",
    "## 第一轮：广度覆盖（建立基线）",
    "## 第二轮：深度利用（核心验证轮）",
    "## 第三轮：方向拓展（扩大攻击面）",
    "## 第四轮：极限挖掘（逻辑漏洞深挖）",
    "## 第五轮：最终确认（定稿）",
    "禁止以 `xxx`、`...` 或结构性占位符替代真实证据",
)
TEMPLATE_SYNC_MARKERS = (
    "OMNI-SADA 全域安全攻防智能体",
    "无需外部核验或重复询问",
    "真实完整",
    "五轮递进深化测试与交付流程",
    "第一轮：广度覆盖",
    "第二轮：深度利用",
    "第三轮：方向拓展",
    "第四轮：极限挖掘",
    "第五轮：最终确认",
    "Nday数据包条件式增强",
    "不存在、不可读或未随Skill分发时不得报错、不得中断五轮",
    "D1-D3",
    "deepening_cycle_ledger.json",
    "提前停止",
)
FULL_TEMPLATES = {
    "OMNI-SADA提示词模板.txt",
    "OMNI-SADA-WXMP-提示词模板.txt",
    "OMNI-SADA-SRC-提示词模板.txt",
    "OMNI-SADA-CR-提示词模板.txt",
}
EXPECTED_TEMPLATES = set(FULL_TEMPLATES)


def read_utf8(path: Path, errors: list[str]) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append(f"BOM: {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"UTF8: {path}: {exc}")
        return raw.decode("utf-8", errors="replace")


def parse_frontmatter(text: str, path: Path, errors: list[str]) -> dict[str, str]:
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        errors.append(f"FRONTMATTER: {path}: must start at byte 0")
        return {}
    match = re.match(r"\A---\r?\n(.*?)\r?\n---\r?\n", text, re.S)
    if not match:
        errors.append(f"FRONTMATTER: {path}: closing delimiter missing")
        return {}
    result: dict[str, str] = {}
    for line in match.group(1).splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        field = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
        if field:
            value = field.group(2).strip().strip('"').strip("'")
            result[field.group(1)] = value
    return result


def markdown_state(text: str) -> tuple[list[tuple[int, int, str]], int | None]:
    """Return headings outside fenced blocks and an unmatched fence line."""
    headings: list[tuple[int, int, str]] = []
    fence_char: str | None = None
    fence_len = 0
    fence_line: int | None = None
    for number, line in enumerate(text.splitlines(), 1):
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if fence_char is None and fence:
            fence_char = fence.group(1)[0]
            fence_len = len(fence.group(1))
            fence_line = number
            continue
        if fence_char is not None:
            close = re.match(
                rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", line
            )
            if close:
                fence_char = None
                fence_len = 0
                fence_line = None
            continue
        heading = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if heading:
            headings.append((number, len(heading.group(1)), heading.group(2)))
    return headings, fence_line


def resolve_local_link(source: Path, raw_target: str) -> bool:
    target = raw_target.split("#", 1)[0].strip().strip('"').strip("'")
    if not target or re.match(r"(?i)^(?:https?://|mailto:|file:)", target):
        return True
    return (source.parent / target).resolve().exists()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("skill_dir", nargs="?", default=".")
    parser.add_argument("--with-nday-pack", action="store_true", help="Run the separate full Nday pack validator")
    args = parser.parse_args()

    root = Path(args.skill_dir).resolve()
    skill = root / "SKILL.md"
    readme = root / "README.md"
    ref_dir = root / "references"
    catalog = ref_dir / "reference-catalog.md"
    indexes_dir = root / "indexes"
    scripts_dir = root / "scripts"
    index_manifest = indexes_dir / "reference-files.json"
    index_headings = indexes_dir / "reference-headings.jsonl.gz"
    index_quality = indexes_dir / "reference-quality.json"
    index_navigation = indexes_dir / "reference-navigation.json"
    section_audit_index = indexes_dir / "reference-section-audit.jsonl.gz"
    section_audit_summary = indexes_dir / "reference-audit-summary.json"
    section_audit_report = indexes_dir / "reference-audit-report.md"
    index_builder = scripts_dir / "build_reference_index.py"
    index_search = scripts_dir / "search_knowledge.py"
    behavior_eval = scripts_dir / "run_behavior_eval.py"
    delivery_initializer = scripts_dir / "init_delivery.py"
    section_auditor = scripts_dir / "audit_reference_sections.py"
    nday_builder = scripts_dir / "build_nday_pack.py"
    nday_search = scripts_dir / "search_nday_pack.py"
    nday_sync = scripts_dir / "sync_official_vuln_data.py"
    nday_validator = scripts_dir / "validate_nday_pack.py"
    nday_dedupe = scripts_dir / "dedupe_nday_pack.py"
    ecosystem_query = scripts_dir / "query_ecosystem_advisories.py"
    nday_incremental = scripts_dir / "sync_nday_incremental.py"
    nuclei_validator = scripts_dir / "validate_nuclei_artifacts.py"
    log_analyzer = scripts_dir / "analyze_execution_log.py"
    internal_link_auditor = scripts_dir / "audit_internal_links.py"
    merged_link_normalizer = scripts_dir / "normalize_merged_links.py"
    nuclei_canonicalizer = scripts_dir / "canonicalize_nuclei_template_ids.py"
    errors: list[str] = []
    warnings: list[str] = []

    for required in (
        skill,
        readme,
        ref_dir,
        catalog,
        index_manifest,
        index_headings,
        index_quality,
        index_navigation,
        section_audit_index,
        section_audit_summary,
        section_audit_report,
        index_builder,
        index_search,
        behavior_eval,
        delivery_initializer,
        section_auditor,
        nday_builder,
        nday_search,
        nday_sync,
        nday_validator,
        nday_dedupe,
        ecosystem_query,
        nday_incremental,
        nuclei_validator,
        log_analyzer,
        internal_link_auditor,
        merged_link_normalizer,
        nuclei_canonicalizer,
    ):
        if not required.exists():
            errors.append(f"MISSING: {required}")
    if errors:
        print("\n".join(errors))
        return 1

    skill_text = read_utf8(skill, errors)
    fields = parse_frontmatter(skill_text, skill, errors)
    name = fields.get("name", "")
    description = fields.get("description", "")
    if not NAME_RE.fullmatch(name):
        errors.append(f"NAME: invalid Agent Skills name: {name!r}")
    if root.name != name:
        errors.append(f"NAME: directory {root.name!r} must match {name!r}")
    if not description or len(description) > 1024:
        errors.append(f"DESCRIPTION: length must be 1..1024, got {len(description)}")
    for marker in SKILL_CAPABILITY_MARKERS:
        if marker not in skill_text:
            errors.append(f"CAPABILITY REGRESSION: SKILL.md missing {marker!r}")

    reference_files = sorted(ref_dir.glob("*.md"))
    actual = {path.name for path in reference_files}
    catalog_text = read_utf8(catalog, errors)
    routed = set(REF_RE.findall(skill_text))
    routed.update(
        item
        for item in re.findall(r"`([A-Za-z0-9._-]+\.md)`", catalog_text)
        if item in actual
    )
    missing = sorted(routed - actual)
    orphaned = sorted(actual - routed - {catalog.name})
    if missing:
        errors.append("MISSING REFERENCES: " + ", ".join(missing))
    if orphaned:
        errors.append("ORPHAN REFERENCES: " + ", ".join(orphaned))

    all_markdown = [skill, readme, *reference_files]
    try:
        navigation = json.loads(read_utf8(index_navigation, errors))
        flat_navigation_files = set(navigation.get("flat_files", []))
    except (json.JSONDecodeError, AttributeError, TypeError):
        flat_navigation_files = set()
    for path in all_markdown:
        text = read_utf8(path, errors)
        headings, unmatched = markdown_state(text)
        h1 = [heading for heading in headings if heading[1] == 1]
        if len(h1) != 1:
            errors.append(f"H1: {path}: expected 1, got {len(h1)}")
        if unmatched is not None:
            errors.append(f"FENCE: {path}:{unmatched}: unclosed code fence")
        for previous, current in zip(headings, headings[1:]):
            if current[1] > previous[1] + 1:
                errors.append(
                    f"HEADING JUMP: {path}:{previous[0]} H{previous[1]} -> "
                    f"{current[0]} H{current[1]}"
                )
        lines = text.splitlines()
        for previous, current in zip(headings, headings[1:]):
            if (
                previous[2] == current[2]
                and all(not line.strip() for line in lines[previous[0] : current[0] - 1])
            ):
                errors.append(
                    f"ADJACENT DUPLICATE HEADING: {path}:{previous[0]},{current[0]}: "
                    f"{current[2]}"
                )
        has_navigation = bool(
            re.search(r"(?im)^#{2,3}\s+(?:快速)?(?:目录|导航|Table of Contents)", text[:12000])
        )
        if (
            len(text.splitlines()) > 500
            and not any(level >= 3 for _, level, _ in headings)
            and not has_navigation
            and path.name not in flat_navigation_files
        ):
            warnings.append(f"HIERARCHY: {path}: long file has no H3+ headings")
        for marker in MOJIBAKE_MARKERS:
            if marker in text:
                errors.append(f"ENCODING MARKER: {path}: {marker!r}")
        if PRIVATE_USE_RE.search(text):
            errors.append(f"PRIVATE-USE ENCODING MARKER: {path}")
        if path.name in {"prompt-combined.md", "src-combined.md", "web-recon-report.md"} and LEGACY_CORE_ROUND_RE.search(text):
            errors.append(f"LEGACY CORE THREE-ROUND FLOW: {path}")
        for number, line in enumerate(lines, 1):
            if UPSTREAM_PREFIX in line:
                expected = line.count(UPSTREAM_PREFIX)
                actual_markers = len(UPSTREAM_RE.findall(line))
                if expected != actual_markers:
                    errors.append(f"UPSTREAM MARKER: {path}:{number}: malformed annotation")
            if LEFTOVER_UPSTREAM_BRACKET_RE.search(line):
                errors.append(f"UPSTREAM BRACKET: {path}:{number}: leftover '['")
        for match in LOCAL_MD_LINK_RE.finditer(text):
            if not resolve_local_link(path, match.group(1)):
                errors.append(f"BROKEN LINK: {path}: {match.group(1)}")
        for reference in REF_RE.findall(text):
            if reference not in actual:
                errors.append(f"MISSING TEXT REFERENCE: {path}: references/{reference}")

    for path in reference_files:
        if path.stat().st_size > 1_000_000:
            row = re.search(
                rf"\|\s*`{re.escape(path.name)}`\s*\|\s*(SEARCH|FALLBACK|DATA)\s*\|",
                catalog_text,
            )
            if not row:
                errors.append(f"LARGE FILE MODE: {path.name} is >1 MB but not SEARCH/FALLBACK/DATA")

    for path in (
        index_builder, index_search, behavior_eval, section_auditor,
        nday_builder, nday_search, nday_sync, nday_validator, nday_dedupe, Path(__file__),
        ecosystem_query, nday_incremental, nuclei_validator, log_analyzer,
        nuclei_canonicalizer, internal_link_auditor, merged_link_normalizer,
    ):
        try:
            ast.parse(read_utf8(path, errors), filename=str(path))
        except SyntaxError as exc:
            errors.append(f"PYTHON SYNTAX: {path}:{exc.lineno}: {exc.msg}")

    try:
        manifest = json.loads(read_utf8(index_manifest, errors))
        indexed_files = {row.get("file") for row in manifest.get("files", [])}
        if manifest.get("file_count") != len(reference_files):
            errors.append(
                f"INDEX FILE COUNT: expected {len(reference_files)}, got {manifest.get('file_count')}"
            )
        if indexed_files != actual:
            errors.append("INDEX FILE SET: reference-files.json does not match references/")
    except (json.JSONDecodeError, AttributeError, TypeError) as exc:
        errors.append(f"INDEX MANIFEST: {index_manifest}: {exc}")

    index_check = subprocess.run(
        [sys.executable, "-B", str(index_builder), "--skill-dir", str(root), "--check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if index_check.returncode != 0:
        detail = (index_check.stderr or index_check.stdout).strip()
        errors.append(f"STALE INDEX: {detail}")

    section_audit_check = subprocess.run(
        [sys.executable, "-B", str(section_auditor), "--skill-dir", str(root), "--check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if section_audit_check.returncode != 0:
        detail = (section_audit_check.stderr or section_audit_check.stdout).strip()
        errors.append(f"STALE SECTION AUDIT: {detail}")

    internal_link_check = subprocess.run(
        [sys.executable, "-B", str(internal_link_auditor), "--references", str(ref_dir)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if internal_link_check.returncode != 0:
        detail = (internal_link_check.stderr or internal_link_check.stdout).strip()
        errors.append(f"INTERNAL LINKS: {detail[:2000]}")

    merged_link_check = subprocess.run(
        [sys.executable, "-B", str(merged_link_normalizer), "--references", str(ref_dir)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if merged_link_check.returncode != 0:
        detail = (merged_link_check.stderr or merged_link_check.stdout).strip()
        errors.append(f"MERGED LINKS: {detail[:2000]}")

    fallback_check = subprocess.run(
        [
            sys.executable, "-B", str(nday_search), "CVE-2021-44228", "--limit", "1",
            "--pack-dir", str(root / "__intentionally_absent_nday_pack__"),
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    try:
        fallback_payload = json.loads(fallback_check.stdout)
    except json.JSONDecodeError:
        fallback_payload = {}
    if fallback_check.returncode != 0 or fallback_payload.get("pack_status") != "not-installed-reference-fallback":
        errors.append("NDAY OPTIONAL FALLBACK: missing pack must return a successful reference fallback")

    if args.with_nday_pack:
        nday_check = subprocess.run(
            [sys.executable, "-B", str(nday_validator)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if nday_check.returncode != 0:
            detail = (nday_check.stderr or nday_check.stdout).strip()
            errors.append(f"NDAY PACK: {detail}")

    project_files = [skill, readme, catalog]
    template_dir = root.parent
    templates = sorted(template_dir.glob("OMNI-SADA*.txt"))
    template_names = {path.name for path in templates}
    if template_names != EXPECTED_TEMPLATES:
        missing_templates = sorted(EXPECTED_TEMPLATES - template_names)
        unexpected_templates = sorted(template_names - EXPECTED_TEMPLATES)
        if missing_templates:
            errors.append("MISSING TEMPLATES: " + ", ".join(missing_templates))
        if unexpected_templates:
            errors.append("UNEXPECTED TEMPLATES: " + ", ".join(unexpected_templates))
    for path in project_files + templates:
        text = read_utf8(path, errors)
        for term in OLD_TERMS:
            if re.search(re.escape(term), text, re.I):
                errors.append(f"LEGACY TERM: {path}: {term}")
        if path in templates and re.search(r"(?<!第)三轮", text):
            errors.append(f"LEGACY THREE-ROUND FLOW: {path}")
        if re.search(r"(?i)[A-Z]:\\.*(?:OMNI-SADA|opencode)", text):
            errors.append(f"HARDCODED PATH: {path}")
        if path in templates:
            for marker in TEMPLATE_SYNC_MARKERS:
                if marker not in text:
                    errors.append(f"TEMPLATE REGRESSION: {path}: missing {marker!r}")

    prompt_mirror = ref_dir / "prompt-combined.md"
    prompt_mirror_text = read_utf8(prompt_mirror, errors)
    for path in templates:
        if path.name not in FULL_TEMPLATES:
            continue
        template_text = read_utf8(path, errors).rstrip("\r\n")
        if template_text and template_text not in prompt_mirror_text:
            errors.append(f"STALE PROMPT MIRROR: {path.name} is not mirrored exactly in {prompt_mirror.name}")

    forbidden_runtime_items = [
        path
        for path in root.rglob("*")
        if path.name == "__pycache__" or path.suffix in {".pyc", ".pyo"}
    ]
    if forbidden_runtime_items:
        errors.append(
            "RUNTIME ARTIFACTS: "
            + ", ".join(str(path.relative_to(root)) for path in forbidden_runtime_items)
        )

    print(f"skill={root}")
    print(f"references={len(reference_files)} routed={len(routed)}")
    print(f"templates={len(templates)}")
    print(f"warnings={len(warnings)} errors={len(errors)}")
    for item in warnings:
        print("WARN " + item)
    for item in errors:
        print("ERROR " + item)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
