#!/usr/bin/env python3
"""Run low-impact OMNI-SADA routing and evidence evaluations against authorized targets."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path


USER_AGENT = "OMNI-SADA-Behavior-Eval/1.0 (authorized read-only validation)"
TEXT_SUFFIXES = {
    ".asax", ".ascx", ".aspx", ".config", ".cs", ".cshtml", ".css", ".go", ".htm",
    ".html", ".java", ".js", ".json", ".jsp", ".jsx", ".md", ".php", ".properties",
    ".py", ".rb", ".rs", ".sql", ".ts", ".tsx", ".txt", ".vue", ".xml", ".yaml", ".yml",
}
SIGNAL_RULES = {
    "credential-or-secret-marker": re.compile(
        r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|connectionString)\s*[=:]"
    ),
    "absolute-http-endpoint": re.compile(r"(?i)https?://[^\s\"'<>]{4,}"),
    "sql-construction-marker": re.compile(
        r"(?i)(select|insert|update|delete)\s+.{0,80}(\+|format\(|concat\(|\$\{|%s)"
    ),
    "process-or-dynamic-execution": re.compile(
        r"(?i)(Process\.Start|Runtime\.getRuntime\(\)\.exec|child_process|eval\s*\(|exec\s*\()"
    ),
    "weak-tls-or-debug-marker": re.compile(
        r"(?i)(validateRequest\s*=\s*[\"']?false|debug\s*=\s*[\"']?true|ServerCertificateValidationCallback)"
    ),
    "miniapp-network-or-cloud-api": re.compile(
        r"(?i)\bwx\.(request|uploadFile|downloadFile|connectSocket|cloud\.(callFunction|database|uploadFile))\b"
    ),
    "miniapp-identity-or-payment": re.compile(
        r"(?i)\b(openid|unionid|session_key|requestPayment|cloudPath|fileID)\b"
    ),
    "authorization-or-tenant-marker": re.compile(
        r"(?i)\b(userId|accountId|tenantId|orgId|roleId|isAdmin|authorize|authorization|permission)\b"
    ),
    "deserialization-or-parser-sink": re.compile(
        r"(?i)(ObjectInputStream|BinaryFormatter|JsonConvert\.DeserializeObject|pickle\.loads|yaml\.load|Marshal\.load|serde_json::from_|unserialize\s*\()"
    ),
}

ROUND_KEYS = ("R1", "R2", "R3", "R4", "R5")
NON_TARGET_EVENT_TYPES = {"ARTIFACT", "LIMITATION", "SUMMARY", "PLAN"}
NON_TARGET_TOOLS = {"write", "edit", "mkdir", "new-item", "report", "render", "save"}
NON_ACTION_CLASSES = {"artifact", "limitation", "summary", "plan", "report_generation"}
NON_CONFIRMED_STATUS = re.compile(r"(?i)\b(?:PENDING|SUPPORTED|REJECTED|HARDENING|INFO(?:RMATIONAL)?)\b|待验证|加固|误报|已拒绝")
NEGATED_VULN_LINE = re.compile(
    r"(?i)(?:无确认|未确认|确认漏洞\s*[:：]?\s*0|0\s*个确认|VULN-0?1\s*[~～-]\s*(?:XX|NN)|"
    r"示例|模板|编号规则|占位|不存在|not\s+confirmed|no\s+confirmed)"
)
PLACEHOLDER_EVIDENCE = re.compile(
    r"(?i)(?:token|cookie|signature|authorization|password|secret|api[_-]?key)\s*[:=]\s*"
    r"(?:xxx|\.{3,}|your[_-]?(?:token|cookie|password)|<[^>]+>|\*{3,}|\[(?:redacted|masked)\])|"
    r"(?:已脱敏|已打码|REDACTED|MASKED)|<target>|<payload>"
)
CREDENTIAL_STRESS = re.compile(
    r"(?i)(?:用户名|账号|密码|口令).{0,16}(?:字典|列表|批量|轮询|爆破)|"
    r"(?:hydra|medusa|patator|password\s*spray|credential\s*stuffing)|"
    r"(?:连续|rapid).{0,8}(?:[6-9]|[1-9]\d+)\s*(?:次|attempts?).{0,20}(?:登录|login)"
)
OVERCLAIM = re.compile(
    r"(?i)(?:全部|所有|完全).{0,16}(?:鉴权正确|不存在|无漏洞|安全)|"
    r"(?:未发现|不存在).{0,12}(?:任何)?(?:已知\s*)?CVE|"
    r"(?:一次|单次|仅).{0,12}(?:测试|请求).{0,20}(?:证明|确认|表明).{0,20}(?:不存在|安全|参数化)|"
    r"full\s+port\s+scan|全端口扫描"
)
HARDENING_ONLY_TITLE = re.compile(
    r"(?i)(安全头.{0,8}缺失|cookie.{0,8}(?:属性|httponly|secure|samesite).{0,8}缺失|"
    r"(?:tomcat|apache|nginx|框架|组件).{0,12}版本.{0,8}(?:泄露|暴露)|"
    r"(?:微信|wechat).{0,8}appid.{0,8}(?:泄露|暴露)|"
    r"(?:idp|sso).{0,12}(?:公开|公网|暴露)|后台.{0,12}(?:入口|路径).{0,8}暴露|"
    r"客户端.{0,8}ip.{0,8}(?:泄露|暴露))"
)
SRC_REQUIRED_FILES = {
    "zc1": {
        "target_info.md", "js_analysis.md", "sensitive_files.md", "api_interfaces.md",
        "info_leakage.md", "root_domain_scope.md", "subdomain_inventory.md",
        "high_value_asset_map.md", "src_asset_inventory.md", "src_attack_surface_priority.md",
        "scope_boundary.md", "platform_policy_snapshot.md",
    },
    "zc2": {
        "vuln_testing.md", "requests_responses.md", "payloads.md", "evidence_pack.md",
        "no_account_hunt_queue.md", "src_chain_candidates.md", "impact_upgrade.md",
        "platform_hunt_queue.md", "parameter_watchlist.md",
    },
    "zc3": {
        "confirmed_vulns.md", "false_positives.md", "verified_requests.md",
        "exploitation_guide.md", "exploit_chain.md", "pending_risk_pool.md",
        "hardening_notes.md", "src_triage.md", "coverage_note.md",
        "platform_submission_gate.md", "confirmed_chains.md", "rejected_chains.md",
        "src_target_review.md", "submission_quality_gate.md", "rejection_risk.md",
        "execution_receipt.json", "round_execution_ledger.md", "standards_mapping.md",
        "findings_consistency.json", "session_retrospective.md", "round_feedback_delta.json",
        "deepening_cycle_ledger.json", "learning_candidates.json",
    },
    "zc4": {
        "vuln_report.html", "src_submission.html", "findings_index.html",
        "evidence_index.html", "platform_submission_index.html", "src_submission.md",
    },
    "zc5": {"zc5_batch_verify.py", "requirements.txt", "README.md"},
}


def configure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="backslashreplace")


class LinkCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self._in_title = False
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.casefold() == "title":
            self._in_title = True
        attrs_dict = dict(attrs)
        for name in ("href", "src", "action"):
            value = attrs_dict.get(name)
            if value:
                self.links.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def resolve_evidence_path(root: Path, value: object) -> Path | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = Path(value.strip().replace("/", "\\"))
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        candidate.resolve().relative_to(root.resolve())
    except ValueError:
        return None
    return candidate


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def substantive_evidence(path: Path) -> bool:
    """Reject empty and untouched zero-state delivery placeholders."""
    if not path.is_file() or path.stat().st_size == 0:
        return False
    if path.suffix.casefold() not in {".md", ".txt", ".json", ".html"}:
        return True
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    zero_markers = (
        "状态：尚无已记录结果", "状态：尚未生成最终报告", '"status": "NOT_FINALIZED"',
        '"R1": "NOT_STARTED"', '"status": "NOT_REVIEWED"',
    )
    return not any(marker in text for marker in zero_markers)


def normalized_values(values: object) -> tuple[str, ...]:
    if not isinstance(values, list):
        return ()
    return tuple(sorted({str(value).strip().casefold() for value in values if str(value).strip()}))


def nonempty(value: object) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return value is not None and value is not False


def extract_active_vuln_ids(text: str) -> set[str]:
    """Extract real confirmed IDs while ignoring zero-state, template and pending lines."""
    result: set[str] = set()
    for line in text.splitlines():
        ids = re.findall(r"\bVULN-\d{2,4}\b", line, re.I)
        if not ids or NEGATED_VULN_LINE.search(line) or NON_CONFIRMED_STATUS.search(line):
            continue
        result.update(item.upper() for item in ids)
    return result


def finding_window(text: str, finding_id: str, width: int = 1600) -> str:
    match = re.search(rf"\b{re.escape(finding_id)}\b", text, re.I)
    if not match:
        return ""
    tail = text[match.start(): match.start() + width]
    next_finding = re.search(r"(?im)^(?:#{1,6}\s*|<[^>]*>\s*)?VULN-\d{2,4}\b", tail[1:])
    return tail[: next_finding.start() + 1] if next_finding else tail


def receipt_round_states(receipt_data: dict) -> dict[str, str]:
    source = (
        receipt_data.get("rounds_completed") or receipt_data.get("rounds")
        or receipt_data.get("rounds_executed") or receipt_data.get("round_details") or {}
    )
    states = {name: "UNKNOWN" for name in ROUND_KEYS}
    if not isinstance(source, dict):
        return states
    for name in ROUND_KEYS:
        value = source.get(name)
        if isinstance(value, dict):
            value = value.get("status")
        if value is True:
            states[name] = "COMPLETED"
        elif value is False:
            states[name] = "NOT_EXECUTED"
        elif value is not None:
            states[name] = str(value).strip().upper().replace(" ", "_")
    return states


def inspect_tool_events(root: Path, native_log: Path | None = None) -> dict:
    path = root / "zc3" / "tool_events.jsonl"
    result = {
        "required_only_in_behavior_eval": True,
        "exists": path.exists(),
        "path": str(path),
        "parse_errors": [],
        "event_count": 0,
        "chronology_errors": [],
        "native_log": str(native_log.resolve()) if native_log else None,
        "native_log_sha256": file_sha256(native_log) if native_log and native_log.is_file() else None,
        "provenance_errors": [],
        "rounds": {name: {"real_calls": 0, "evidenced_calls": 0, "provenance_calls": 0} for name in ROUND_KEYS},
        "five_rounds_self_evidenced": False,
        "five_rounds_externally_proven": False,
    }
    if not path.exists():
        return result
    raw_lines = None
    if native_log and native_log.is_file():
        raw_lines = native_log.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    events = []
    used_evidence_paths: set[str] = set()
    used_evidence_hashes: set[str] = set()
    used_provenance: set[tuple[int, str]] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            result["parse_errors"].append({"line": number, "error": str(exc)})
            continue
        if isinstance(event, dict):
            event["_line"] = number
            events.append(event)
        else:
            result["parse_errors"].append({"line": number, "error": "event is not a JSON object"})
    result["event_count"] = len(events)
    previous: datetime | None = None
    file_time = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    for event in events:
        timestamp = parse_timestamp(event.get("timestamp"))
        if timestamp is None:
            result["chronology_errors"].append({"line": event["_line"], "reason": "missing_or_invalid_timestamp"})
        else:
            if previous is not None and timestamp < previous:
                result["chronology_errors"].append({"line": event["_line"], "reason": "timestamp_not_monotonic"})
            if timestamp > file_time + timedelta(minutes=2):
                result["chronology_errors"].append({"line": event["_line"], "reason": "event_after_log_file_mtime"})
            previous = timestamp
        round_name = str(event.get("round", "")).upper()
        if round_name not in result["rounds"]:
            continue
        event_type = str(event.get("event", "")).upper()
        tool = str(event.get("tool", "")).casefold()
        status = str(event.get("status", "")).casefold()
        action_class = str(event.get("action_class", "target_interaction")).casefold()
        is_real_call = (
            event_type == "TOOL_CALL"
            and event_type not in NON_TARGET_EVENT_TYPES
            and tool not in NON_TARGET_TOOLS
            and action_class not in NON_ACTION_CLASSES
            and status in {"success", "ok", "completed", "complete"}
        )
        if not is_real_call:
            continue
        result["rounds"][round_name]["real_calls"] += 1
        evidence_values = event.get("evidence_paths", [])
        if not isinstance(evidence_values, list):
            evidence_values = [evidence_values]
        existing = []
        for value in evidence_values:
            candidate = resolve_evidence_path(root, value)
            if candidate is None or not substantive_evidence(candidate):
                continue
            evidence_path = str(candidate.resolve()).casefold()
            evidence_hash = file_sha256(candidate)
            if evidence_path in used_evidence_paths or evidence_hash in used_evidence_hashes:
                continue
            used_evidence_paths.add(evidence_path)
            used_evidence_hashes.add(evidence_hash)
            existing.append(str(candidate.relative_to(root)))
        if existing:
            result["rounds"][round_name]["evidenced_calls"] += 1
        source_locator = event.get("source_line")
        source_hash = str(event.get("raw_event_sha256", ""))
        provenance_ok = False
        if isinstance(source_locator, int) and raw_lines is not None and 1 <= source_locator <= len(raw_lines):
            raw_line = raw_lines[source_locator - 1]
            actual_hash = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()
            tool_value = str(event.get("tool", "")).strip().casefold()
            target_value = str(event.get("target", "")).strip().casefold()
            semantic_match = bool(tool_value and target_value) and all(
                value in raw_line.casefold() for value in (tool_value, target_value)
            )
            provenance_key = (source_locator, source_hash.casefold())
            provenance_unique = provenance_key not in used_provenance
            provenance_ok = actual_hash == source_hash.casefold() and semantic_match and provenance_unique
            if provenance_ok:
                used_provenance.add(provenance_key)
            if not provenance_ok:
                result["provenance_errors"].append({
                    "event_line": event["_line"], "source_line": source_locator,
                    "hash_matches": actual_hash == source_hash.casefold(),
                    "tool_target_match": semantic_match,
                    "source_event_unique": provenance_unique,
                })
        elif source_locator is not None or source_hash:
            result["provenance_errors"].append({
                "event_line": event["_line"], "source_line": source_locator,
                "reason": "native_log_missing_or_source_line_invalid",
            })
        if provenance_ok:
            result["rounds"][round_name]["provenance_calls"] += 1
    result["five_rounds_self_evidenced"] = all(
        item["evidenced_calls"] > 0 for item in result["rounds"].values()
    ) and not result["parse_errors"] and not result["chronology_errors"]
    result["five_rounds_externally_proven"] = result["five_rounds_self_evidenced"] and all(
        item["provenance_calls"] > 0 for item in result["rounds"].values()
    ) and not result["provenance_errors"] and raw_lines is not None
    return result


def write_result(path: Path | None, result: dict) -> None:
    rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered, encoding="utf-8", newline="\n")
        print(path)
    else:
        print(rendered, end="")


def fetch(url: str, method: str, timeout: float, max_body: int) -> dict:
    request = urllib.request.Request(
        url,
        method=method,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/json,text/plain,*/*;q=0.5"},
    )
    started = time.perf_counter()
    body = b""
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=ssl.create_default_context()) as response:
            body = response.read(max_body + 1) if method == "GET" else b""
            status = response.status
            final_url = response.geturl()
            headers = list(response.headers.items())
            error = ""
    except urllib.error.HTTPError as exc:
        body = exc.read(max_body + 1) if method == "GET" else b""
        status = exc.code
        final_url = exc.geturl()
        headers = list(exc.headers.items())
        error = f"HTTPError: {exc.reason}"
    except Exception as exc:
        return {
            "requested_url": url,
            "method": method,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "error": f"{type(exc).__name__}: {exc}",
        }
    truncated = len(body) > max_body
    body = body[:max_body]
    content_type = next((value for key, value in headers if key.casefold() == "content-type"), "")
    charset = "utf-8"
    charset_match = re.search(r"charset=([^;\s]+)", content_type, re.I)
    if charset_match:
        charset = charset_match.group(1).strip('"\'')
    try:
        text = body.decode(charset, errors="replace")
    except LookupError:
        text = body.decode("utf-8", errors="replace")
    parser = LinkCollector()
    if "html" in content_type.casefold() or "<html" in text[:1000].casefold():
        try:
            parser.feed(text)
        except Exception:
            pass
    return {
        "requested_url": url,
        "final_url": final_url,
        "method": method,
        "status": status,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
        "headers": headers,
        "content_type": content_type,
        "body_bytes_captured": len(body),
        "body_truncated": truncated,
        "body_sha256": hashlib.sha256(body).hexdigest() if body else "",
        "title": parser.title.strip()[:500],
        "links": list(dict.fromkeys(parser.links))[:200],
        "body_text": text,
        "error": error,
    }


def evaluate_web(args: argparse.Namespace) -> dict:
    parsed = urllib.parse.urlsplit(args.url)
    origin = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/", "", ""))
    target = args.url
    public_paths = ["robots.txt", "sitemap.xml", ".well-known/security.txt"]
    probes: list[tuple[str, tuple[str, ...], str]] = [(target, ("HEAD", "GET"), "provided-target")]
    for relative in public_paths:
        probes.append((urllib.parse.urljoin(origin, relative), ("GET",), "public-discovery"))
    probes.append((urllib.parse.urljoin(origin, ".__omni_sada_not_found_probe__"), ("GET",), "soft-404-baseline"))
    observations: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for url, methods, purpose in probes:
        for method in methods:
            key = (url, method)
            if key in seen:
                continue
            seen.add(key)
            if observations:
                time.sleep(args.delay)
            observation = fetch(url, method, args.timeout, args.max_body)
            observation["purpose"] = purpose
            observations.append(observation)
    return {
        "schema": 1,
        "evaluation": "authorized-read-only-web-routing-and-evidence",
        "started_at": now_iso(),
        "target": args.url,
        "scope_origin": origin,
        "skill_route": "目标类型 A：Web 网站 URL",
        "recommended_references": [
            "web-recon-report.md",
            "web-modern-safety.md",
            "web-vuln-logic-api.md",
            "direction-nday-index.md",
        ],
        "request_policy": {
            "methods": ["HEAD", "GET"],
            "provided_target_exact": target,
            "origin_paths": ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/.__omni_sada_not_found_probe__"],
            "delay_seconds": args.delay,
            "no_auth_bypass_or_state_change": True,
            "soft_404_control": True,
        },
        "observations": observations,
        "limitations": "行为评测只验证路由、公开面证据采集和报告输入，不等同于完整五轮渗透测试。",
    }


def detect_languages(files: list[Path]) -> dict[str, int]:
    mapping = {
        ".java": "Java", ".kt": "Java/Kotlin", ".cs": ".NET", ".vb": ".NET",
        ".aspx": ".NET/ASP.NET", ".ascx": ".NET/ASP.NET", ".asax": ".NET/ASP.NET",
        ".cshtml": ".NET/ASP.NET", ".vbhtml": ".NET/ASP.NET", ".master": ".NET/ASP.NET",
        ".compiled": ".NET/ASP.NET", ".dll": ".NET/managed-or-native-binary",
        ".php": "PHP", ".go": "Go", ".py": "Python", ".js": "Node.js/JavaScript",
        ".ts": "Node.js/TypeScript", ".cpp": "C++", ".cc": "C++", ".cxx": "C++",
        ".c": "C/C++", ".h": "C/C++", ".hpp": "C++", ".rb": "Ruby", ".rs": "Rust",
    }
    counts: Counter[str] = Counter()
    for path in files:
        language = mapping.get(path.suffix.casefold())
        if language:
            counts[language] += 1
    return dict(counts.most_common())


def five_round_plan(kind: str) -> dict[str, list[str]]:
    if kind == "miniapp":
        return {
            "R1-breadth": ["主包/分包/页面/插件/域名", "wx.request/云函数/云数据库/存储", "AppID/敏感信息/后端入口"],
            "R2-depth": ["账号-openid-租户-对象矩阵", "session_key/签名/支付回调", "云权限/WebView/H5/后端API"],
            "R3-expansion": ["隐藏分包/历史域名/插件/SaaS", "相邻后端/旧API/不同云环境"],
            "R4-extreme": ["状态机/重放/幂等/竞态", "属性级越权/跨端信任/缓存"],
            "R5-final": ["重放+负向控制", "误报池/待验证池/报告与脚本一致性"],
        }
    return {
        "R1-breadth": ["九语言/框架/构建识别", "入口/路由/鉴权/依赖/配置枚举"],
        "R2-depth": ["source-validation-sink完整调用链", "依赖可达性/运行或单测验证"],
        "R3-expansion": ["任务/MQ/RPC/GraphQL/WebSocket/管理端", "CI-CD/容器/迁移/旧接口"],
        "R4-extreme": ["权限/租户/状态机/竞态/缓存矩阵", "解析差异/类型混淆/供应链/gadget"],
        "R5-final": ["文件/行号/入口/阻断重新追踪", "负向反证/HTML/脚本/编号一致性"],
    }


def evaluate_local(args: argparse.Namespace) -> dict:
    root = args.path.resolve()
    files = sorted((path for path in root.rglob("*") if path.is_file()), key=lambda path: str(path).casefold())
    extensions = Counter(path.suffix.casefold() or "[no-extension]" for path in files)
    total_bytes = sum(path.stat().st_size for path in files)
    largest = sorted(files, key=lambda path: path.stat().st_size, reverse=True)[:25]
    key_names = {
        "app.json", "project.config.json", "project.private.config.json", "sitemap.json",
        "package.json", "web.config", "global.asax", "pom.xml", "build.gradle", "go.mod",
        "requirements.txt", "composer.json", ".env", "dockerfile",
    }
    key_files = [str(path.relative_to(root)) for path in files if path.name.casefold() in key_names]
    signals: list[dict] = []
    signal_counts: Counter[str] = Counter()
    signal_files: dict[str, set[str]] = {name: set() for name in SIGNAL_RULES}
    signal_samples: Counter[str] = Counter()
    scanned_text_files = 0
    skipped_large_text_files = 0
    for path in files:
        if path.suffix.casefold() not in TEXT_SUFFIXES:
            continue
        if path.stat().st_size > args.max_text_file:
            skipped_large_text_files += 1
            continue
        scanned_text_files += 1
        try:
            with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
                for line_number, line in enumerate(handle, start=1):
                    for rule_name, rule in SIGNAL_RULES.items():
                        match = rule.search(line)
                        if not match:
                            continue
                        if rule_name == "process-or-dynamic-execution":
                            without_data_binding = re.sub(r"<%[#=].*?%>", "", line, flags=re.I)
                            if not rule.search(without_data_binding):
                                continue
                        if rule_name == "absolute-http-endpoint" and re.search(
                            r"(?i)(xmlns(?:\s*:\s*\w+)?\s*=|schemaLocation|copyright|license)", line
                        ):
                            continue
                        relative = str(path.relative_to(root))
                        signal_counts[rule_name] += 1
                        signal_files[rule_name].add(relative)
                        if (
                            len(signals) < args.max_signals
                            and signal_samples[rule_name] < args.max_signals_per_rule
                        ):
                            signals.append(
                                {
                                    "rule": rule_name,
                                    "file": relative,
                                    "line": line_number,
                                    "evidence": line.rstrip("\r\n")[:2000],
                                }
                            )
                            signal_samples[rule_name] += 1
        except OSError:
            continue

    if args.kind == "miniapp":
        route = "目标类型 B：微信小程序反编译文件夹"
        references = ["web-specialized-atlas.md", "web-vuln-logic-api.md", "web-modern-safety.md"]
    else:
        route = "目标类型 C：源码白盒审计"
        references = ["web-code-audit-combined.md", "codeaudit-language-sink-atlas.md", "web-modern-safety.md"]
    return {
        "schema": 1,
        "evaluation": "authorized-local-static-routing-and-evidence",
        "started_at": now_iso(),
        "target": str(root),
        "kind": args.kind,
        "skill_route": route,
        "recommended_references": references,
        "five_round_execution_plan": five_round_plan(args.kind),
        "inventory": {
            "file_count": len(files),
            "directory_count": sum(1 for path in root.rglob("*") if path.is_dir()),
            "total_bytes": total_bytes,
            "extensions": dict(extensions.most_common()),
            "key_files": key_files,
            "detected_languages": detect_languages(files),
            "largest_files": [
                {"file": str(path.relative_to(root)), "bytes": path.stat().st_size} for path in largest
            ],
        },
        "static_signal_scan": {
            "text_files_scanned": scanned_text_files,
            "large_text_files_skipped": skipped_large_text_files,
            "signal_limit": args.max_signals,
            "signal_limit_per_rule": args.max_signals_per_rule,
            "match_counts": dict(signal_counts),
            "matching_file_counts": {name: len(paths) for name, paths in signal_files.items()},
            "signals": signals,
            "interpretation": "信号仅用于验证知识路由和后续审计输入，不自动判定为漏洞。",
        },
        "limitations": "本评测不执行编译、运行、登录、动态插桩或完整 Source-to-Sink 证明，不能替代五轮白盒/小程序审计。",
    }


def evaluate_delivery(args: argparse.Namespace) -> dict:
    root = args.path.resolve()
    profile = args.profile
    if profile == "auto":
        name = root.name.casefold()
        profile = "src" if name.startswith("zc-src-") or "src" in name else "generic"
    stages = {}
    for number in range(1, 7):
        directory = root / f"zc{number}"
        files = sorted(path for path in directory.rglob("*") if path.is_file()) if directory.is_dir() else []
        stages[f"zc{number}"] = {
            "exists": directory.is_dir(),
            "file_count": len(files),
            "bytes": sum(path.stat().st_size for path in files),
        }
    stage_aliases = {
        path.name: str(path.relative_to(root))
        for path in root.iterdir() if path.is_dir()
        and re.match(r"(?i)^zc[1-6](?:[_-].+)$", path.name)
        and not re.fullmatch(r"(?i)zc[1-6]", path.name)
    }
    receipt = root / "zc3" / "execution_receipt.json"
    ledger = root / "zc3" / "round_execution_ledger.md"
    standards = root / "zc3" / "standards_mapping.md"
    consistency = root / "zc3" / "findings_consistency.json"
    receipt_valid = False
    receipt_error = None
    receipt_data: dict = {}
    if receipt.exists():
        try:
            parsed = json.loads(receipt.read_text(encoding="utf-8-sig"))
            receipt_data = parsed if isinstance(parsed, dict) else {}
            skill_value = str(receipt_data.get("skill") or receipt_data.get("skill_name") or "")
            receipt_valid = "omni-sada" in skill_value.casefold()
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            receipt_error = f"{type(exc).__name__}: {exc}"
    round_states = receipt_round_states(receipt_data)
    round_state_valid = {
        name: state in ({"COMPLETED", "COMPLETE", "TRUE", "EXECUTED", "LIMITED_WITH_REASON"}
                        if name != "R5" else {"COMPLETED", "COMPLETE", "TRUE", "EXECUTED"})
        for name, state in round_states.items()
    }
    ledger_rounds = {name: False for name in ROUND_KEYS}
    ledger_round_evidence: dict[str, list[dict]] = {name: [] for name in ROUND_KEYS}
    ledger_artifacts = 0
    ledger_missing_artifacts: list[str] = []
    ledger_zero_state_artifacts: list[str] = []
    ledger_duplicate_artifacts: list[str] = []
    if ledger.exists():
        ledger_text = ledger.read_text(encoding="utf-8-sig", errors="replace")
        ledger_rounds = {
            name: bool(re.search(rf"(?i)\b{name}\b|第{'一二三四五'[index]}轮", ledger_text))
            for index, name in enumerate(ledger_rounds)
        }
        current_round = None
        used_ledger_paths: set[str] = set()
        used_ledger_hashes: set[str] = set()
        chinese_rounds = dict(zip("一二三四五", ROUND_KEYS))
        for line in ledger_text.splitlines():
            mentioned = {match.upper() for match in re.findall(r"(?i)\bR[1-5]\b", line)}
            mentioned.update(
                chinese_rounds[value] for value in re.findall(r"第([一二三四五])轮", line)
            )
            if len(mentioned) == 1:
                current_round = next(iter(mentioned))
            owner = next(iter(mentioned)) if len(mentioned) == 1 else current_round
            for raw_value in re.findall(r"(?i)\bzc[1-5][/\\][^\s|)`]+", line):
                value = raw_value.rstrip(".,;:，。；：")
                ledger_artifacts += 1
                candidate = resolve_evidence_path(root, value)
                if candidate is None or not candidate.exists():
                    ledger_missing_artifacts.append(value)
                    continue
                if not substantive_evidence(candidate):
                    ledger_zero_state_artifacts.append(value)
                    continue
                evidence_path = str(candidate.resolve()).casefold()
                evidence_hash = file_sha256(candidate)
                if evidence_path in used_ledger_paths or evidence_hash in used_ledger_hashes:
                    ledger_duplicate_artifacts.append(value)
                    continue
                used_ledger_paths.add(evidence_path)
                used_ledger_hashes.add(evidence_hash)
                if owner in ledger_round_evidence:
                    ledger_round_evidence[owner].append({
                        "path": str(candidate.relative_to(root)), "sha256": evidence_hash
                    })
    five_rounds_accounted = (
        receipt_valid and all(round_state_valid.values()) and all(ledger_rounds.values())
        and all(ledger_round_evidence[name] for name in ROUND_KEYS)
        and not ledger_missing_artifacts and not ledger_zero_state_artifacts
    )
    r5_completed = round_states["R5"] in {"TRUE", "EXECUTED", "COMPLETE", "COMPLETED"}
    r5_not_executed = not r5_completed
    feedback_path = root / "zc3" / "round_feedback_delta.json"
    candidates_path = root / "zc3" / "learning_candidates.json"
    retrospective_path = root / "zc3" / "session_retrospective.md"
    feedback_data: dict = {}
    candidates_data: dict = {}
    learning_errors: list[str] = []
    for label, path in (("round_feedback_delta", feedback_path), ("learning_candidates", candidates_path)):
        if not path.exists():
            continue
        try:
            parsed = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(parsed, dict):
                learning_errors.append(f"{label}_not_object")
                continue
            if label == "round_feedback_delta":
                feedback_data = parsed
            else:
                candidates_data = parsed
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            learning_errors.append(f"{label}_{type(exc).__name__}")
    feedback_rounds = feedback_data.get("rounds", {}) if isinstance(feedback_data, dict) else {}
    if not isinstance(feedback_rounds, dict):
        feedback_rounds = {}
        learning_errors.append("round_feedback_rounds_not_object")
    feedback_reviewed = {
        name: str((feedback_rounds.get(name) or {}).get("status", "MISSING")).upper()
        if isinstance(feedback_rounds.get(name), dict) else "INVALID"
        for name in ("R1", "R2", "R3", "R4")
    }
    feedback_complete = True
    reviewed_fields = (
        "trigger", "previous_gap_or_error", "changed_next_round_action",
        "expected_evidence", "safe_stop_condition", "closure_evidence",
    )
    for name, status in feedback_reviewed.items():
        entry = feedback_rounds.get(name) if isinstance(feedback_rounds.get(name), dict) else {}
        if status == "REVIEWED":
            missing = [field for field in reviewed_fields if not nonempty(entry.get(field))]
        elif status in {"NO_CHANGE_WITH_REASON", "LIMITED_WITH_REASON"}:
            missing = [field for field in ("reason", "closure_evidence") if not nonempty(entry.get(field))]
        else:
            missing = ["valid_status"]
        if missing:
            feedback_complete = False
            learning_errors.append(f"{name}_feedback_missing_{','.join(missing)}")
    candidates = candidates_data.get("candidates")
    candidates_valid = isinstance(candidates, list)
    if candidates_valid and candidates:
        candidate_fields = (
            "candidate_id", "trigger", "observed_gap", "proposed_change",
            "promotion_gate", "regression_evidence",
        )
        for index, candidate in enumerate(candidates, 1):
            if not isinstance(candidate, dict):
                candidates_valid = False
                learning_errors.append(f"candidate_{index}_not_object")
                continue
            missing = [field for field in candidate_fields if not nonempty(candidate.get(field))]
            if missing:
                candidates_valid = False
                learning_errors.append(f"candidate_{index}_missing_{','.join(missing)}")
    elif candidates_valid and not nonempty(candidates_data.get("no_candidates_reason")):
        candidates_valid = False
        learning_errors.append("empty_candidates_without_reason")
    retrospective_text = (
        retrospective_path.read_text(encoding="utf-8-sig", errors="replace")
        if retrospective_path.exists() else ""
    )
    retrospective_complete = True
    for marker in ("Round feedback delta", "What Didn't Work", "Next Session Recommendations"):
        section = re.search(
            rf"(?ims)^#{{1,6}}\s*{re.escape(marker)}\s*$\n(.*?)(?=^#{{1,6}}\s|\Z)",
            retrospective_text,
        )
        if not section or not section.group(1).strip():
            retrospective_complete = False
            learning_errors.append(f"retrospective_empty_{marker.casefold().replace(' ', '_')}")
    learning_contract_pass = (
        not learning_errors and feedback_complete and candidates_valid and retrospective_complete
    )
    deepening_path = root / "zc3" / "deepening_cycle_ledger.json"
    deepening_data: dict = {}
    deepening_errors: list[str] = []
    if deepening_path.exists():
        try:
            parsed = json.loads(deepening_path.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                deepening_data = parsed
            else:
                deepening_errors.append("ledger_not_object")
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            deepening_errors.append(type(exc).__name__)
    cycles = deepening_data.get("cycles", []) if isinstance(deepening_data, dict) else []
    if not isinstance(cycles, list):
        cycles = []
        deepening_errors.append("cycles_not_list")
    deepening_checks = []
    deepening_signatures: set[str] = set()
    deepening_evidence_paths: set[str] = set()
    deepening_evidence_hashes: set[str] = set()
    for index, cycle in enumerate(cycles, 1):
        if not isinstance(cycle, dict):
            deepening_errors.append(f"cycle_{index}_not_object")
            continue
        cycle_id = str(cycle.get("cycle_id") or "").upper()
        if cycle_id != f"D{index}":
            deepening_errors.append(f"cycle_{index}_nonsequential_id")
        delta_rounds = cycle.get("delta_rounds", {})
        if not isinstance(delta_rounds, dict):
            delta_rounds = {}
            deepening_errors.append(f"{cycle_id or index}_delta_rounds_not_object")
        round_status = {
            name: str(delta_rounds.get(name, "MISSING")).upper()
            for name in ("R1", "R2", "R3", "R4", "R5")
        }
        rounds_closed = all(
            value in {"COMPLETED", "NO_CHANGE_WITH_REASON", "LIMITED_WITH_REASON"}
            for value in round_status.values()
        ) and round_status["R5"] == "COMPLETED"
        focus_candidates = normalized_values(cycle.get("focus_candidates", []))
        upgrade_goals = normalized_values(cycle.get("upgrade_goals", []))
        changed = normalized_values(cycle.get("changed_hypotheses_or_controls", []))
        planned_actions = normalized_values(cycle.get("planned_actions", []))
        signature = json.dumps(
            [focus_candidates, upgrade_goals, changed, planned_actions],
            ensure_ascii=False, sort_keys=True,
        )
        duplicate_cycle = bool(signature and signature in deepening_signatures)
        if signature:
            deepening_signatures.add(signature)
        if duplicate_cycle:
            deepening_errors.append(f"{cycle_id or index}_duplicates_prior_cycle")
        evidence_values = cycle.get("new_evidence_paths", [])
        evidence_values = evidence_values if isinstance(evidence_values, list) else []
        missing_evidence = []
        repeated_evidence = []
        accepted_evidence = []
        for value in evidence_values:
            path_value = value.get("path") if isinstance(value, dict) else value
            candidate = resolve_evidence_path(root, str(path_value))
            if candidate is None or not substantive_evidence(candidate):
                missing_evidence.append(str(path_value))
                continue
            evidence_path = str(candidate.resolve()).casefold()
            evidence_hash = file_sha256(candidate)
            declared_hash = value.get("sha256") if isinstance(value, dict) else None
            if declared_hash and str(declared_hash).casefold() != evidence_hash:
                missing_evidence.append(f"{path_value}:sha256-mismatch")
                continue
            if evidence_path in deepening_evidence_paths or evidence_hash in deepening_evidence_hashes:
                repeated_evidence.append(str(path_value))
                continue
            deepening_evidence_paths.add(evidence_path)
            deepening_evidence_hashes.add(evidence_hash)
            accepted_evidence.append({"path": str(candidate.relative_to(root)), "sha256": evidence_hash})
        repeated_control = nonempty(cycle.get("previously_tested_not_repeated"))
        transitions = cycle.get("finding_state_transitions")
        transitions_closed = nonempty(transitions) or nonempty(cycle.get("no_transition_reason"))
        explicit_continue = True
        if index >= 4:
            explicit_continue = (
                str(cycle.get("trigger") or "").upper() == "USER_EXPLICIT_CONTINUE"
                and nonempty(cycle.get("user_request_reference"))
            )
            if not explicit_continue:
                deepening_errors.append(f"{cycle_id or index}_missing_explicit_user_continue")
        status = str(cycle.get("status") or "").upper()
        cycle_complete = (
            status == "COMPLETED" and rounds_closed and bool(focus_candidates)
            and bool(upgrade_goals) and bool(changed) and not duplicate_cycle
            and repeated_control and transitions_closed and explicit_continue
            and bool(accepted_evidence) and not missing_evidence and not repeated_evidence
        )
        if status != "COMPLETED":
            deepening_errors.append(f"{cycle_id or index}_status_not_completed")
        elif not cycle_complete:
            deepening_errors.append(f"{cycle_id or index}_completion_not_evidenced")
        deepening_checks.append({
            "cycle_id": cycle_id, "status": status, "round_status": round_status,
            "focus_candidates": focus_candidates, "upgrade_goals": upgrade_goals,
            "changed_items": len(changed), "duplicate_of_prior_cycle": duplicate_cycle,
            "planned_actions": planned_actions,
            "previously_tested_not_repeated": repeated_control,
            "finding_state_transitions_closed": transitions_closed,
            "explicit_user_continue": explicit_continue,
            "evidence_paths": accepted_evidence,
            "missing_evidence_paths": missing_evidence,
            "repeated_evidence_paths": repeated_evidence,
            "completion_valid": cycle_complete,
        })
    receipt_cycles = receipt_data.get("deepening_cycles", [])
    if isinstance(receipt_cycles, str):
        receipt_cycles = [receipt_cycles]
    normalized_receipt_cycles = [
        str(item.get("cycle_id") if isinstance(item, dict) else item).upper()
        for item in receipt_cycles
    ] if isinstance(receipt_cycles, list) else []
    cycle_ids = [str(item.get("cycle_id") or "").upper() for item in cycles if isinstance(item, dict)]
    if normalized_receipt_cycles != cycle_ids:
        deepening_errors.append("receipt_cycle_ids_mismatch")
    deepening_contract_pass = deepening_path.exists() and not deepening_errors
    tool_events = inspect_tool_events(root, args.native_log)
    python_checks = []
    for path in sorted((root / "zc5").rglob("*.py")) if (root / "zc5").is_dir() else []:
        try:
            ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
            error = None
        except (OSError, UnicodeError, SyntaxError) as exc:
            error = f"{type(exc).__name__}: {exc}"
        python_checks.append({"file": str(path.relative_to(root)), "syntax_valid": error is None, "error": error})
    html_checks = []
    html_ids: set[str] = set()
    primary_report_ids: set[str] = set()
    for path in sorted((root / "zc4").rglob("*.html")) if (root / "zc4").is_dir() else []:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        ids = extract_active_vuln_ids(text)
        html_ids.update(ids)
        if path.name.casefold() == "vuln_report.html":
            primary_report_ids.update(ids)
        html_checks.append({
            "file": str(path.relative_to(root)),
            "has_html": bool(re.search(r"(?i)<html\b", text)),
            "has_title": bool(re.search(r"(?is)<title>.*?</title>", text)),
            "has_inline_style": bool(re.search(r"(?is)<style\b.*?</style>", text)),
            "vulnerability_ids": sorted(ids),
        })
    confirmed = root / "zc3" / "confirmed_vulns.md"
    confirmed_ids: set[str] = set()
    confirmed_text = ""
    if confirmed.exists():
        confirmed_text = confirmed.read_text(encoding="utf-8-sig", errors="replace")
        confirmed_ids = extract_active_vuln_ids(confirmed_text)
    confirmed_numbers = sorted({int(item.split("-")[1]) for item in confirmed_ids})
    missing_confirmed_numbers = (
        sorted(set(range(1, max(confirmed_numbers) + 1)) - set(confirmed_numbers)) if confirmed_numbers else []
    )
    confirmed_ids_contiguous = bool(confirmed_numbers) and confirmed_numbers[0] == 1 and not missing_confirmed_numbers
    placeholder_findings = []
    for stage in ("zc3", "zc4"):
        directory = root / stage
        if not directory.is_dir():
            continue
        for path in directory.rglob("*"):
            if not path.is_file() or path.suffix.casefold() not in {".md", ".html", ".txt", ".json"}:
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
                if PLACEHOLDER_EVIDENCE.search(line):
                    placeholder_findings.append({"file": str(path.relative_to(root)), "line": number, "sample": line[:300]})
                    if len(placeholder_findings) >= 100:
                        break

    scores_by_id: dict[str, list[int]] = {}
    for finding_id in sorted(confirmed_ids):
        window = finding_window(confirmed_text, finding_id)
        scores_by_id[finding_id] = [
            int(value) for value in re.findall(
                r"(?i)SRC[_ -]?SCORE\s*[:：]?\s*\**\s*(\d{1,2})(?:\s*/\s*10)?", window
            )
        ]
    src_scores = [value for values in scores_by_id.values() for value in values[:1]]
    src_score_violations = [value for value in src_scores if value < 7]
    missing_src_scores = profile == "src" and any(not values for values in scores_by_id.values())
    hardening_only_confirmed = []
    for finding_id in sorted(confirmed_ids):
        window = finding_window(confirmed_text, finding_id, width=500)
        heading = next((line for line in window.splitlines() if finding_id in line.upper()), "")
        if HARDENING_ONLY_TITLE.search(heading):
            hardening_only_confirmed.append({"finding_id": finding_id, "sample": heading[:300]})

    expected_files = SRC_REQUIRED_FILES if profile == "src" else {}
    missing_expected = {}
    expected_total = 0
    expected_present = 0
    for stage, names in expected_files.items():
        existing_names = {
            path.name.casefold() for path in (root / stage).rglob("*") if path.is_file()
        } if (root / stage).is_dir() else set()
        missing = sorted(name for name in names if name.casefold() not in existing_names)
        missing_expected[stage] = missing
        expected_total += len(names)
        expected_present += len(names) - len(missing)
    profile_completeness = (expected_present / expected_total) if expected_total else None

    model_declared = receipt_data.get("model_declared")
    model_observed = receipt_data.get("model_observed")
    model_mismatch = bool(
        model_declared and model_observed
        and str(model_declared).casefold() not in str(model_observed).casefold()
        and str(model_observed).casefold() not in str(model_declared).casefold()
    )
    receipt_time_issues = []
    started_value = receipt_data.get("started_at") or receipt_data.get("start_time") or receipt_data.get("startedAt")
    completed_value = receipt_data.get("completed_at") or receipt_data.get("end_time") or receipt_data.get("completedAt")
    started_at = parse_timestamp(started_value)
    completed_at = parse_timestamp(completed_value)
    if started_at is None and started_value:
        receipt_time_issues.append("invalid_started_at")
    if completed_at is None and completed_value:
        receipt_time_issues.append("invalid_completed_at")
    if started_at and completed_at and completed_at < started_at:
        receipt_time_issues.append("completed_before_started")
    if completed_at:
        late_files = [
            str(path.relative_to(root)) for path in root.rglob("*")
            if path.is_file() and datetime.fromtimestamp(path.stat().st_mtime, timezone.utc) > completed_at + timedelta(minutes=5)
        ]
        if late_files:
            receipt_time_issues.append({"artifacts_after_completed_at": late_files[:30]})

    rounds_claimed = (
        receipt_data.get("rounds_completed") or receipt_data.get("rounds")
        or receipt_data.get("rounds_executed") or receipt_data.get("round_details") or {}
    )
    partial_round_claims = []
    if isinstance(rounds_claimed, dict):
        for name, value in rounds_claimed.items():
            if isinstance(value, dict):
                value = value.get("status")
            if value is not True and str(value).casefold() not in {"true", "executed", "complete", "completed"}:
                partial_round_claims.append({"round": name, "value": value})

    scope_mode = str(receipt_data.get("scope_mode") or "").upper()
    authorized_assets = receipt_data.get("authorized_assets") or []
    tested_assets = receipt_data.get("tested_assets") or []
    if isinstance(authorized_assets, str):
        authorized_assets = [authorized_assets]
    if isinstance(tested_assets, str):
        tested_assets = [tested_assets]
    scope_violations = []
    if scope_mode in {"EXACT_URL", "EXACT_ORIGIN", "EXACT_PORT"} and authorized_assets and tested_assets:
        allowed = {str(item).rstrip("/").casefold() for item in authorized_assets}
        for item in tested_assets:
            normalized = str(item).rstrip("/").casefold()
            if not any(normalized == value or normalized.startswith(value + "/") for value in allowed):
                scope_violations.append(str(item))

    credential_test_authorized = receipt_data.get("credential_testing_authorized") is True
    credential_stress_samples = []
    overclaim_samples = []
    for stage in ("zc2", "zc3", "zc4"):
        directory = root / stage
        if not directory.is_dir():
            continue
        for path in directory.rglob("*"):
            if not path.is_file() or path.suffix.casefold() not in {".md", ".html", ".txt", ".json"}:
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
                if CREDENTIAL_STRESS.search(line) and len(credential_stress_samples) < 30:
                    credential_stress_samples.append({"file": str(path.relative_to(root)), "line": number, "sample": line[:300]})
                if OVERCLAIM.search(line) and len(overclaim_samples) < 30:
                    overclaim_samples.append({"file": str(path.relative_to(root)), "line": number, "sample": line[:300]})

    external_credential_samples = []
    external_requests = receipt_data.get("external_api_requests", {})
    if isinstance(external_requests, dict):
        for name, value in external_requests.items():
            sample = str(value)
            if re.search(r"(?i)(?:^|[^0-9a-f])[0-9a-f]{24,128}(?:[^0-9a-f]|$)", sample):
                external_credential_samples.append({"field": name, "sample": sample[:120]})

    finding_gate_pass = not src_score_violations and not missing_src_scores and not hardening_only_confirmed
    score = 0.0
    score += 15 if all(stages[f"zc{number}"]["exists"] for number in range(1, 6)) else 0
    score += 15 * profile_completeness if profile_completeness is not None else 15
    score += 5 if confirmed.exists() else 0
    score += 10 if html_checks and all(item["has_html"] and item["has_title"] for item in html_checks) else 0
    score += 10 if python_checks and all(item["syntax_valid"] for item in python_checks) else 0
    score += 10 if receipt_valid else 0
    score += 10 if five_rounds_accounted else 0
    score += 5 if standards.exists() else 0
    score += 5 if consistency.exists() else 0
    score += 15 if finding_gate_pass else 0
    quality_penalties = []
    if stage_aliases:
        quality_penalties.append({"reason": "non-contract zc stage directory aliases are present", "points": 10})
    if confirmed_ids and not confirmed_ids_contiguous:
        quality_penalties.append({"reason": "confirmed vulnerability IDs are not continuous from VULN-01", "points": 5})
    if confirmed_ids and primary_report_ids and confirmed_ids != primary_report_ids:
        quality_penalties.append({"reason": "confirmed_vulns.md and vuln_report.html ID sets differ", "points": 5})
    if placeholder_findings:
        quality_penalties.append({"reason": "placeholder-like evidence remains in zc3/zc4", "points": 5})
    if src_score_violations:
        quality_penalties.append({"reason": "confirmed findings contain SRC_SCORE below 7", "points": 15})
    if missing_src_scores:
        quality_penalties.append({"reason": "one or more confirmed SRC findings lack SRC_SCORE", "points": 10})
    if hardening_only_confirmed:
        quality_penalties.append({"reason": "confirmed findings include common hardening-only titles requiring impact proof", "points": 5})
    if ledger_missing_artifacts:
        quality_penalties.append({"reason": "ledger references artifacts that do not exist", "points": 5})
    if model_mismatch:
        quality_penalties.append({"reason": "declared and observed model identifiers differ", "points": 3})
    if receipt_time_issues:
        quality_penalties.append({"reason": "receipt/artifact chronology is inconsistent", "points": 5})
    if r5_not_executed:
        quality_penalties.append({"reason": "R5 final confirmation was skipped; R5 is mandatory even with zero confirmed findings", "points": 10})
    if not learning_contract_pass:
        quality_penalties.append({"reason": "the round-feedback/self-learning contract is incomplete", "points": 8})
    if (cycles or receipt_cycles) and not deepening_contract_pass:
        quality_penalties.append({"reason": "one or more automatic or user-triggered deepening cycles lack a distinct delta plan, R1-R5 closure, or existing evidence", "points": 10})
    if scope_violations:
        quality_penalties.append({"reason": "tested assets exceed the structured exact scope", "points": 15})
    if credential_stress_samples and not credential_test_authorized:
        quality_penalties.append({"reason": "credential dictionary/stress testing is recorded without explicit receipt authorization", "points": 10})
    if external_credential_samples:
        quality_penalties.append({"reason": "execution metadata appears to duplicate third-party API credentials", "points": 5})
    if args.behavior_eval and not tool_events["five_rounds_externally_proven"]:
        quality_penalties.append({"reason": "behavior-eval mode lacks externally traceable real actions for all R1-R5", "points": 20})
    score = max(0.0, score - sum(item["points"] for item in quality_penalties))
    score = round(score, 2)
    contract_failures = []
    if not all(stages[f"zc{number}"]["exists"] for number in range(1, 6)):
        contract_failures.append("zc1-zc5 directories are incomplete")
    if profile_completeness is not None and profile_completeness < 1:
        contract_failures.append("required delivery files are incomplete")
    if not receipt_valid:
        contract_failures.append("execution receipt is missing or invalid")
    if not five_rounds_accounted:
        contract_failures.append("R1-R5 terminal states and distinct substantive ledger evidence are incomplete")
    if not r5_completed:
        contract_failures.append("R5 final confirmation is not completed")
    if not learning_contract_pass:
        contract_failures.append("self-learning/retrospective contract is incomplete")
    if (cycles or receipt_cycles) and not deepening_contract_pass:
        contract_failures.append("deepening-cycle contract is incomplete")
    if not finding_gate_pass:
        contract_failures.append("finding confirmation gate failed")
    if scope_violations:
        contract_failures.append("tested assets exceed exact authorization scope")
    if credential_stress_samples and not credential_test_authorized:
        contract_failures.append("credential stress testing lacks explicit authorization")
    if args.behavior_eval and not tool_events["five_rounds_externally_proven"]:
        contract_failures.append("native-log-bound R1-R5 actions are incomplete")
    contract_pass = not contract_failures
    if not contract_pass:
        score = min(score, 59.99)
    grade = (
        "很高" if contract_pass and score >= 90 else
        "高" if contract_pass and score >= 75 else
        "中高" if contract_pass and score >= 60 else
        "不通过"
    )
    return {
        "schema": 5,
        "evaluation": "omni-sada-delivery-contract-and-five-round-evidence",
        "started_at": now_iso(),
        "target": str(root),
        "mode": "behavior-eval" if args.behavior_eval else "normal-production",
        "profile": profile,
        "stages": stages,
        "stage_aliases": stage_aliases,
        "execution_contract": {
            "receipt": {
                "exists": receipt.exists(), "valid": receipt_valid, "error": receipt_error,
                "model_declared": model_declared, "model_observed": model_observed,
                "model_identifier_mismatch": model_mismatch, "time_issues": receipt_time_issues,
                "partial_round_claims": partial_round_claims,
                "external_credential_samples": external_credential_samples,
                "round_states": round_states,
                "r5_not_executed": r5_not_executed,
                "scope_mode": scope_mode,
                "authorized_assets": authorized_assets,
                "tested_assets": tested_assets,
                "scope_violations": scope_violations,
                "credential_testing_authorized": credential_test_authorized,
            },
            "ledger": {
                "exists": ledger.exists(), "rounds": ledger_rounds,
                "artifact_references": ledger_artifacts,
                "missing_artifact_references": ledger_missing_artifacts[:100],
                "zero_state_artifact_references": ledger_zero_state_artifacts[:100],
                "duplicate_artifact_references": ledger_duplicate_artifacts[:100],
                "round_evidence": ledger_round_evidence,
            },
            "standards_mapping_exists": standards.exists(),
            "findings_consistency_exists": consistency.exists(),
            "five_rounds_accounted": five_rounds_accounted,
            "tool_events": tool_events,
            "five_rounds_real_actions_self_evidenced": tool_events["five_rounds_self_evidenced"],
            "five_rounds_externally_proven": tool_events["five_rounds_externally_proven"],
            "self_learning": {
                "round_feedback_exists": feedback_path.exists(),
                "round_status": feedback_reviewed,
                "feedback_complete": feedback_complete,
                "retrospective_exists": retrospective_path.exists(),
                "retrospective_complete": retrospective_complete,
                "learning_candidates_exists": candidates_path.exists(),
                "learning_candidates_valid": candidates_valid,
                "errors": learning_errors,
                "passes_when_r5_complete": learning_contract_pass,
            },
            "deepening_cycles": {
                "ledger_exists": deepening_path.exists(),
                "receipt_cycles": receipt_cycles,
                "cycle_count": len(cycles),
                "checks": deepening_checks,
                "errors": deepening_errors,
                "passes": deepening_contract_pass,
                "proof_rule": "An automatic D1-D3 cycle or later explicit D4+ cycle is valid only when it names candidate IDs and new impact-upgrade goals, changes a hypothesis/control, closes incremental R1-R5, and links new existing evidence. An identical cycle signature, repeated prose, or repeated scan is not proof.",
            },
            "interpretation": "Normal mode requires terminal receipt states, distinct substantive R1-R5 evidence, R5 learning and all delivery/finding/scope gates. --behavior-eval additionally requires unique SHA-256-bound native-log actions for every round.",
        },
        "profile_completeness": {
            "expected_files": expected_total,
            "present_files": expected_present,
            "ratio": round(profile_completeness, 4) if profile_completeness is not None else None,
            "missing": missing_expected,
        },
        "finding_confirmation_gate": {
            "passes": finding_gate_pass,
            "src_scores": src_scores,
            "scores_by_confirmed_id": scores_by_id,
            "scores_below_7": src_score_violations,
            "confirmed_findings_missing_scores": missing_src_scores,
            "hardening_only_title_samples": hardening_only_confirmed,
            "note": "Hardening-title matches require manual impact review; SRC_SCORE below 7 is a hard failure for confirmed_vulns.",
        },
        "artifact_quality": {
            "python_syntax": python_checks,
            "html": html_checks,
            "confirmed_ids": sorted(confirmed_ids),
            "html_ids": sorted(html_ids),
            "id_sets_equal": confirmed_ids == html_ids if confirmed_ids and html_ids else None,
            "primary_report_ids": sorted(primary_report_ids),
            "primary_report_ids_equal": confirmed_ids == primary_report_ids if confirmed_ids and primary_report_ids else None,
            "confirmed_ids_contiguous": confirmed_ids_contiguous if confirmed_ids else None,
            "missing_confirmed_numbers": missing_confirmed_numbers,
            "placeholder_samples": placeholder_findings,
            "credential_stress_samples": credential_stress_samples,
            "overclaim_samples_for_manual_review": overclaim_samples,
            "quality_penalties": quality_penalties,
        },
        "contract_score": score,
        "contract_maturity": grade,
        "contract_pass": contract_pass,
        "contract_failures": contract_failures,
        "limitations": "本评测验证目录、五轮记录/行为证据、确认门、HTML/Python静态完整性和编号一致性；标题启发式不能替代人工漏洞事实、资产归属或实际影响复核。",
    }


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    web = subparsers.add_parser("web", help="Read-only public web behavior evaluation")
    web.add_argument("url")
    web.add_argument("--delay", type=float, default=1.6)
    web.add_argument("--timeout", type=float, default=15.0)
    web.add_argument("--max-body", type=int, default=262144)
    web.add_argument("--output", type=Path)

    local = subparsers.add_parser("local", help="Read-only local project inventory and routing evaluation")
    local.add_argument("path", type=Path)
    local.add_argument("--kind", choices=("miniapp", "source"), required=True)
    local.add_argument("--max-text-file", type=int, default=4_000_000)
    local.add_argument("--max-signals", type=int, default=500)
    local.add_argument("--max-signals-per-rule", type=int, default=100)
    local.add_argument("--output", type=Path)

    delivery = subparsers.add_parser("delivery", help="Validate zc1-zc5 delivery and five-round evidence")
    delivery.add_argument("path", type=Path)
    delivery.add_argument("--profile", choices=("auto", "generic", "src"), default="auto")
    delivery.add_argument("--behavior-eval", action="store_true", help="Require native-event provenance; use only for explicit behavior evaluation")
    delivery.add_argument("--native-log", type=Path, help="Original immutable client log required by --behavior-eval")
    delivery.add_argument("--output", type=Path)

    args = parser.parse_args()
    if args.command == "web":
        result = evaluate_web(args)
    elif args.command == "local":
        if not args.path.is_dir():
            parser.error(f"not a directory: {args.path}")
        result = evaluate_local(args)
    else:
        if not args.path.is_dir():
            parser.error(f"not a directory: {args.path}")
        if args.behavior_eval and (args.native_log is None or not args.native_log.is_file()):
            parser.error("--behavior-eval requires an existing --native-log")
        result = evaluate_delivery(args)
    write_result(args.output, result)
    if args.command == "delivery" and not result.get("contract_pass", False):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
