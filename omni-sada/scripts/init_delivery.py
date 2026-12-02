#!/usr/bin/env python3
"""Initialize the deterministic OMNI-SADA zc1-zc5 SRC delivery contract."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

from run_behavior_eval import SRC_REQUIRED_FILES


TITLES = {
    "target_info.md": "目标信息",
    "scope_boundary.md": "授权范围与第三方边界",
    "platform_policy_snapshot.md": "SRC 平台政策快照",
    "confirmed_vulns.md": "确认漏洞列表（当前 0 个）",
    "false_positives.md": "误报与反证",
    "pending_risk_pool.md": "待验证风险池",
    "hardening_notes.md": "安全加固建议",
    "coverage_note.md": "覆盖与限制说明",
    "round_execution_ledger.md": "五轮执行台账",
    "deepening_cycle_ledger.json": "对话级追测批次台账",
    "standards_mapping.md": "安全标准映射",
    "README.md": "OMNI-SADA 复测脚本说明",
    "requirements.txt": "OMNI-SADA zc5 requirements",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def markdown_zero_state(name: str) -> str:
    title = TITLES.get(name, Path(name).stem.replace("_", " "))
    if name == "requirements.txt":
        return "# No third-party dependency is required for the zero-state delivery.\n"
    return f"# {title}\n\n状态：尚无已记录结果；执行过程中必须用真实证据更新本文件。\n"


def write_new(path: Path, content: str) -> bool:
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Delivery root containing zc1-zc5")
    parser.add_argument("--target", required=True, help="Authorized target summary")
    parser.add_argument(
        "--scope-mode", required=True,
        choices=("EXACT_URL", "EXACT_ORIGIN", "EXACT_PORT", "HOST", "ROOT_DOMAIN", "CIDR"),
    )
    parser.add_argument("--authorized-asset", action="append", default=[])
    parser.add_argument("--client", default="unknown")
    parser.add_argument("--model-declared")
    parser.add_argument("--behavior-eval", action="store_true")
    args = parser.parse_args()

    root = args.root.resolve()
    created: list[str] = []
    for number in range(1, 6):
        (root / f"zc{number}").mkdir(parents=True, exist_ok=True)
    for stage, names in SRC_REQUIRED_FILES.items():
        for name in sorted(names):
            path = root / stage / name
            if name == "execution_receipt.json":
                payload = {
                    "schema": 1,
                    "skill_name": "omni-sada",
                    "skill_version": "1.01",
                    "mode": "behavior-eval" if args.behavior_eval else "normal-production",
                    "client": args.client,
                    "model_declared": args.model_declared,
                    "model_observed": None,
                    "started_at": now_iso(),
                    "completed_at": None,
                    "target": args.target,
                    "scope_mode": args.scope_mode,
                    "authorized_assets": args.authorized_asset or [args.target],
                    "tested_assets": [],
                    "credential_testing_authorized": False,
                    "rounds_completed": {f"R{i}": "NOT_STARTED" for i in range(1, 6)},
                    "deepening_cycles": [],
                    "deepening_policy": {
                        "automatic": True,
                        "max_automatic_cycles": 3,
                        "early_stop_required": True,
                    },
                    "references_loaded": [],
                    "nday_pack_status": "not-checked",
                    "limitations": [],
                }
                content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
            elif name == "findings_consistency.json":
                content = json.dumps({
                    "schema": 1,
                    "confirmed_count": 0,
                    "confirmed_ids": [],
                    "checks": {"zc3_zc4_zc5_consistent": False},
                    "status": "NOT_FINALIZED",
                }, ensure_ascii=False, indent=2) + "\n"
            elif name == "learning_candidates.json":
                content = json.dumps({
                    "schema": 1,
                    "candidates": [],
                    "no_candidates_reason": "",
                    "promotion_note": "No candidate is promoted without recurrence, authority plus regression, deterministic fix, or user approval.",
                }, ensure_ascii=False, indent=2) + "\n"
            elif name == "round_feedback_delta.json":
                content = json.dumps({
                    "schema": 1,
                    "rounds": {
                        f"R{i}": {
                            "status": "NOT_REVIEWED",
                            "reason": "",
                            "trigger": [],
                            "previous_gap_or_error": [],
                            "preserved_evidence": [],
                            "changed_next_round_action": [],
                            "expected_evidence": [],
                            "safe_stop_condition": [],
                            "closure_evidence": [],
                        } for i in range(1, 5)
                    },
                    "rule": "Repeated scans without a changed hypothesis, control, tool, or evidence target are not learning.",
                }, ensure_ascii=False, indent=2) + "\n"
            elif name == "deepening_cycle_ledger.json":
                content = json.dumps({
                    "schema": 1,
                    "baseline_cycle": "D0",
                    "automatic_policy": {
                        "enabled": True,
                        "max_cycles": 3,
                        "roles": {
                            "D1": "impact-upgrade",
                            "D2": "role-tenant-state-related-interface-or-chain",
                            "D3": "remaining-blind-spots-and-adversarial-confirmation",
                        },
                        "early_stop": "no high-value candidate/new evidence/state transition/new hypothesis, unsafe or out-of-scope action, or low information gain",
                    },
                    "cycles": [],
                    "skipped_cycles": [],
                    "next_cycle": "D1",
                    "required_cycle_fields": [
                        "cycle_id", "focus_candidates", "upgrade_goals",
                        "previously_tested_not_repeated", "changed_hypotheses_or_controls",
                        "planned_actions", "delta_rounds", "new_evidence_paths",
                        "finding_state_transitions", "status",
                    ],
                    "later_cycle_rule": "D4+ additionally requires trigger=USER_EXPLICIT_CONTINUE and a non-empty user_request_reference.",
                    "rule": "D0 is followed by up to three automatic candidate-driven cycles; identical focus/goals/controls, unchanged scans, forced empty cycles, or resetting zc1-zc5 are invalid. Later explicit requests may append D4+ only for new high-value goals.",
                }, ensure_ascii=False, indent=2) + "\n"
            elif name == "session_retrospective.md":
                content = (
                    "# 会话复盘\n\n状态：尚无已记录结果；R5必须填写以下各节。\n\n"
                    "## Round feedback delta\n\n"
                    "## What Didn't Work\n\n"
                    "## Next Session Recommendations\n"
                )
            elif name.endswith(".html"):
                title = Path(name).stem.replace("_", " ")
                content = (
                    "<!doctype html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
                    f"<title>{title}</title></head><body><h1>{title}</h1>"
                    "<p>状态：尚未生成最终报告。</p></body></html>\n"
                )
            elif name.endswith(".py"):
                content = (
                    "#!/usr/bin/env python3\n"
                    "\"\"\"Zero-state verifier; replace only with evidence-backed checks.\"\"\"\n\n"
                    "def main() -> int:\n"
                    "    print('NO_CONFIRMED_FINDINGS')\n"
                    "    return 0\n\n"
                    "if __name__ == '__main__':\n"
                    "    raise SystemExit(main())\n"
                )
            else:
                content = markdown_zero_state(name)
            if write_new(path, content):
                created.append(str(path.relative_to(root)))

    print(json.dumps({"root": str(root), "created": created, "created_count": len(created)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
