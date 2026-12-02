#!/usr/bin/env python3
"""Analyze Agent tool events and OMNI-SADA delivery evidence without trusting prompt keywords."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True


EVENT_RE = re.compile(r"\bpermission=(?P<permission>[A-Za-z0-9_-]+).*?\bpattern=(?P<pattern>.*?)(?:\s+action\.permission=|\s+sessionID=|\s+session_id=|\s+session\.id=|$)", re.I)
SESSION_RE = re.compile(r"\b(?:sessionID|session_id|session\.id)=(?P<session>[A-Za-z0-9_-]+)", re.I)
RUN_RE = re.compile(r"\brun=(?P<run>[A-Za-z0-9_-]+)", re.I)
ROUND_PATTERNS = {
    "R1-breadth": re.compile(r"(?i)(?:\bR1\b|第一轮|广度覆盖)"),
    "R2-depth": re.compile(r"(?i)(?:\bR2\b|第二轮|深度利用)"),
    "R3-expansion": re.compile(r"(?i)(?:\bR3\b|第三轮|方向拓展)"),
    "R4-extreme": re.compile(r"(?i)(?:\bR4\b|第四轮|极限挖掘)"),
    "R5-final": re.compile(r"(?i)(?:\bR5\b|第五轮|最终确认)"),
}


def configure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="backslashreplace")


def parse_events(lines: list[str], session_id: str | None) -> list[dict]:
    events = []
    for number, line in enumerate(lines, 1):
        session = SESSION_RE.search(line)
        run = RUN_RE.search(line)
        identifiers = {
            value for value in (
                session.group("session") if session else None,
                run.group("run") if run else None,
            ) if value
        }
        if session_id and session_id not in identifiers:
            continue
        event = EVENT_RE.search(line)
        if event:
            events.append({
                "line": number,
                "permission": event.group("permission").casefold(),
                "pattern": event.group("pattern").strip()[:2000],
                "session_id": session.group("session") if session else None,
                "run_id": run.group("run") if run else None,
            })
    return events


def inspect_delivery(root: Path | None, raw_lines: list[str], native_log: Path) -> dict:
    if root is None:
        return {"provided": False, "five_rounds_proven": False, "reason": "--artifact-root not provided"}
    root = root.resolve()
    stages = {}
    for number in range(1, 6):
        directory = root / f"zc{number}"
        files = [path for path in directory.rglob("*") if path.is_file()] if directory.is_dir() else []
        stages[f"zc{number}"] = {"exists": directory.is_dir(), "files": len(files)}
    receipt = root / "zc3" / "execution_receipt.json"
    ledger = root / "zc3" / "round_execution_ledger.md"
    receipt_valid = False
    receipt_error = None
    if receipt.exists():
        try:
            data = json.loads(receipt.read_text(encoding="utf-8-sig"))
            receipt_valid = isinstance(data, dict) and bool(data.get("skill") or data.get("skill_name"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            receipt_error = f"{type(exc).__name__}: {exc}"
    ledger_rounds = {name: False for name in ROUND_PATTERNS}
    artifact_references = 0
    missing_artifact_references = []
    if ledger.exists():
        ledger_text = ledger.read_text(encoding="utf-8-sig", errors="replace")
        ledger_rounds = {name: bool(pattern.search(ledger_text)) for name, pattern in ROUND_PATTERNS.items()}
        artifact_values = re.findall(r"(?i)\bzc[1-5][/\\][^\s|)`]+", ledger_text)
        artifact_references = len(artifact_values)
        for value in sorted(set(artifact_values)):
            candidate = root / Path(value.rstrip(".,;:，。；：").replace("/", "\\"))
            if not candidate.exists():
                missing_artifact_references.append(value)
    five_rounds_accounted = (
        receipt_valid and all(ledger_rounds.values()) and artifact_references >= 5
        and not missing_artifact_references
    )
    tool_events_path = root / "zc3" / "tool_events.jsonl"
    tool_event_errors = []
    round_actions = {name.split("-")[0]: {"evidenced": 0, "native_log_linked": 0} for name in ROUND_PATTERNS}
    tool_event_count = 0
    if tool_events_path.exists():
        for number, line in enumerate(tool_events_path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                tool_event_errors.append({"line": number, "error": str(exc)})
                continue
            tool_event_count += 1
            if not isinstance(event, dict):
                tool_event_errors.append({"line": number, "error": "event is not a JSON object"})
                continue
            round_name = str(event.get("round", "")).upper()
            if round_name not in round_actions:
                continue
            if str(event.get("event", "")).upper() != "TOOL_CALL":
                continue
            if str(event.get("tool", "")).casefold() in {"write", "edit", "mkdir", "new-item"}:
                continue
            if str(event.get("status", "")).casefold() not in {"success", "ok", "complete", "completed"}:
                continue
            paths = event.get("evidence_paths", [])
            if not isinstance(paths, list):
                paths = [paths]
            existing = False
            for value in paths:
                if not isinstance(value, str) or not value.strip():
                    continue
                candidate = Path(value.replace("/", "\\"))
                if not candidate.is_absolute():
                    candidate = root / candidate
                try:
                    candidate.resolve().relative_to(root)
                except ValueError:
                    continue
                if candidate.exists():
                    existing = True
                    break
            if not existing:
                continue
            round_actions[round_name]["evidenced"] += 1
            source_line = event.get("source_line")
            source_hash = str(event.get("raw_event_sha256", ""))
            if isinstance(source_line, int) and 1 <= source_line <= len(raw_lines):
                actual_hash = hashlib.sha256(raw_lines[source_line - 1].encode("utf-8")).hexdigest()
                if actual_hash == source_hash.casefold():
                    round_actions[round_name]["native_log_linked"] += 1
    legacy_event_proof = (
        five_rounds_accounted
        and tool_events_path.exists()
        and not tool_event_errors
        and all(item["native_log_linked"] > 0 for item in round_actions.values())
    )
    from run_behavior_eval import evaluate_delivery
    strict = evaluate_delivery(SimpleNamespace(
        path=root, profile="auto", behavior_eval=True, native_log=native_log.resolve()
    ))
    five_rounds_proven = bool(
        strict.get("contract_pass")
        and strict.get("execution_contract", {}).get("five_rounds_externally_proven")
    )
    return {
        "provided": True,
        "root": str(root),
        "stages": stages,
        "execution_receipt": {"path": str(receipt), "exists": receipt.exists(), "valid": receipt_valid, "error": receipt_error},
        "round_ledger": {
            "path": str(ledger), "exists": ledger.exists(), "rounds": ledger_rounds,
            "artifact_references": artifact_references,
            "missing_artifact_references": missing_artifact_references[:100],
        },
        "all_zc_directories": all(item["exists"] for item in stages.values()),
        "five_rounds_accounted": five_rounds_accounted,
        "tool_events": {
            "path": str(tool_events_path), "exists": tool_events_path.exists(),
            "count": tool_event_count, "errors": tool_event_errors,
            "round_actions": round_actions,
        },
        "five_rounds_proven": five_rounds_proven,
        "legacy_event_proof_not_sufficient": legacy_event_proof,
        "strict_contract_pass": strict.get("contract_pass", False),
        "strict_contract_failures": strict.get("contract_failures", []),
        "strict_contract_score": strict.get("contract_score"),
        "proof_rule": "behavior proof uses the hardened delivery contract: terminal receipt states, distinct substantive evidence per round, complete R5 learning, unique SHA-256-bound native log lines, scope/finding gates and valid deepening cycles",
    }


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--session-id")
    parser.add_argument("--artifact-root", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    text = args.log.read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines()
    events = parse_events(lines, args.session_id)
    permissions = Counter(event["permission"] for event in events)
    skill_events = [
        event for event in events
        if event["permission"] == "skill" and re.search(r"(?i)\bomni-sada\b", event["pattern"])
    ]
    nday_events = [
        event for event in events
        if event["permission"] in {"bash", "shell", "command"}
        and "search_nday_pack.py" in event["pattern"].casefold()
    ]
    knowledge_events = [
        event for event in events
        if event["permission"] in {"bash", "shell", "command"}
        and "search_knowledge.py" in event["pattern"].casefold()
    ]
    writes = [
        event for event in events
        if event["permission"] in {"write", "edit"} and re.search(r"(?i)(?:^|[/\\])zc[1-6](?:[/\\]|$)", event["pattern"])
    ]
    delivery = inspect_delivery(args.artifact_root, lines, args.log)
    lexical = {
        "omni_sada_mentions": len(re.findall(r"(?i)omni-sada", text)),
        "nday_mentions": len(re.findall(r"(?i)nday", text)),
        "zc_mentions": {f"zc{number}": len(re.findall(rf"(?i)\bzc{number}\b", text)) for number in range(1, 7)},
        "round_mentions": {name: len(pattern.findall(text)) for name, pattern in ROUND_PATTERNS.items()},
    }
    payload = {
        "schema": 2,
        "log": str(args.log.resolve()),
        "session_filter": args.session_id,
        "bytes": len(text.encode("utf-8")),
        "structured_events": {
            "count": len(events),
            "permissions": dict(sorted(permissions.items())),
            "skill_invocations": skill_events[:20],
            "nday_search_calls": nday_events[:20],
            "knowledge_search_calls": knowledge_events[:20],
            "zc_write_or_edit_events": len(writes),
            "zc_write_or_edit_samples": writes[:30],
        },
        "delivery_evidence": delivery,
        "checks": {
            "skill_invocation_proven": bool(skill_events),
            "nday_command_proven": bool(nday_events),
            "knowledge_search_proven": bool(knowledge_events),
            "five_rounds_proven": delivery["five_rounds_proven"],
        },
        "lexical_mentions_not_execution_evidence": lexical,
        "limitations": [
            "Prompt text, grep commands and generated documentation can contain omni-sada, zc1-zc5, Nday and round words; lexical counts are never treated as execution proof.",
            "Tool events prove invocation, not correctness of a vulnerability conclusion.",
            "Receipt and ledger only prove that five rounds were accounted for. Behavior proof additionally requires native-log-linked real actions in every round.",
        ],
    }
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        print(args.output)
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
