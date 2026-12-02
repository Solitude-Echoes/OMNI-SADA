#!/usr/bin/env python3
"""Audit stored YAML artifacts and optionally run Nuclei's native syntax validator.

Sample validation is deliberately non-authoritative: it may write a separate report,
but it can never replace the release baseline.  Only an explicit, successful full
canonical validation with ``--promote-baseline`` updates the pack audit and summary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True


ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def configure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="backslashreplace")


def nuclei_version(executable: str | None) -> tuple[str | None, str | None]:
    """Return a stable semantic version and a compact diagnostic string."""
    if not executable:
        return None, None
    try:
        completed = subprocess.run(
            [executable, "-version"], capture_output=True, timeout=30, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None, None
    output = (completed.stdout + completed.stderr).decode("utf-8", errors="replace")
    output = ANSI_RE.sub("", output).strip()
    match = re.search(r"(?i)\bv?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\b", output)
    version = match.group(0) if match else None
    if version and not version.lower().startswith("v"):
        version = "v" + version
    return version, output[-2000:] if output else None


def canonical_digest(rows: list[tuple[int, str]]) -> str:
    """Hash the ordered canonical artifact IDs and their stored content hashes."""
    digest = hashlib.sha256()
    for artifact_id, content_sha256 in rows:
        digest.update(f"{artifact_id}\t{content_sha256}\n".encode("ascii"))
    return digest.hexdigest()


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pack-dir",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "omni-sada-nday-pack",
    )
    native_group = parser.add_mutually_exclusive_group()
    native_group.add_argument(
        "--native-sample",
        type=int,
        help="Extract and syntax-validate this many canonical YAML rows (never promotes baseline)",
    )
    native_group.add_argument(
        "--native-all",
        action="store_true",
        help="Extract and syntax-validate the complete canonical YAML set",
    )
    parser.add_argument("--nuclei-path", type=Path, help="Explicit Nuclei executable path")
    parser.add_argument("--require-nuclei", action="store_true")
    parser.add_argument(
        "--promote-baseline",
        action="store_true",
        help="Replace the release baseline after a successful --native-all validation",
    )
    parser.add_argument("--output", type=Path, help="Write a non-baseline report to this path")
    args = parser.parse_args()
    if args.native_sample is not None and args.native_sample < 1:
        parser.error("--native-sample must be a positive integer")
    if args.promote_baseline and not (args.native_all and args.require_nuclei):
        parser.error("--promote-baseline requires --native-all and --require-nuclei")
    if args.promote_baseline and args.output:
        parser.error("--promote-baseline writes the canonical audit; do not combine it with --output")

    pack = args.pack_dir.resolve()
    database = pack / "catalog.sqlite3"
    if not database.exists():
        parser.error(f"Nday pack not found: {database}")
    connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    identity_available = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='nuclei_template_identity'"
    ).fetchone() is not None
    rows = connection.execute(
        """SELECT a.id,a.title,a.content_zlib,a.sha256,COALESCE(n.is_canonical,1)
        FROM artifacts a LEFT JOIN nuclei_template_identity n ON n.artifact_id=a.id
        WHERE a.artifact_kind='yaml-detection-template' ORDER BY a.id"""
        if identity_available
        else "SELECT id,title,content_zlib,sha256,1 FROM artifacts "
        "WHERE artifact_kind='yaml-detection-template' ORDER BY id"
    )
    signatures = Counter()
    protocols = Counter()
    total = 0
    template_ids: dict[str, int] = {}
    duplicate_ids: Counter[str] = Counter()
    missing_ids = 0
    canonical_rows: list[tuple[int, str]] = []
    runtime_ineligible: list[dict] = []
    for artifact_id, title, compressed, content_sha256, is_canonical in rows:
        raw = zlib.decompress(compressed)
        total += 1
        signed = bool(re.search(rb"(?m)^#\s*digest:\s*\S+", raw))
        signatures["embedded-digest" if signed else "unsigned-or-unverified"] += 1
        template_protocols = []
        if re.search(rb"(?m)^\s*javascript\s*:", raw):
            template_protocols.append("javascript")
        if re.search(rb"(?m)^\s*code\s*:", raw):
            template_protocols.append("code")
        if not template_protocols:
            template_protocols.append("request")
        protocols.update(template_protocols)
        if bool(is_canonical):
            canonical_rows.append((artifact_id, content_sha256))
            if {"javascript", "code"}.intersection(template_protocols) and not signed:
                runtime_ineligible.append(
                    {
                        "artifact_id": artifact_id,
                        "title": title,
                        "protocols": template_protocols,
                        "reason": "unsigned-runtime-ineligible-nuclei-v3.11+",
                    }
                )
        id_match = re.search(rb"(?mi)^\s*id\s*:\s*['\"]?([^'\"#\r\n]+)", raw)
        if id_match:
            template_id = id_match.group(1).decode("utf-8", errors="strict").strip().casefold()
            if template_id in template_ids:
                duplicate_ids[template_id] += 1
            else:
                template_ids[template_id] = artifact_id
        else:
            missing_ids += 1

    canonical_count = len(canonical_rows)
    canonical_set_sha256 = canonical_digest(canonical_rows)
    nuclei = str(args.nuclei_path.resolve()) if args.nuclei_path else shutil.which("nuclei")
    if nuclei and not Path(nuclei).is_file():
        parser.error(f"Nuclei executable not found: {nuclei}")
    current_version, version_output = nuclei_version(nuclei)
    baseline_path = pack / "audit" / "nuclei-validation.json"
    previous = None
    if baseline_path.exists():
        try:
            previous = json.loads(baseline_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            previous = None

    requested = canonical_count if args.native_all else (args.native_sample or 0)
    native: dict = {
        "requested": requested,
        "scope": "full-canonical" if args.native_all else ("sample" if requested else "none"),
        "tool": nuclei,
        "nuclei_version": current_version,
        "nuclei_version_output": version_output,
        "canonical_count": canonical_count,
        "canonical_set_sha256": canonical_set_sha256,
        "status": "not-requested",
        "exit_code": None,
    }
    if not requested and isinstance(previous, dict):
        prior_native = previous.get("native_validation", {})
        reusable = (
            previous.get("canonical_set_sha256") == canonical_set_sha256
            and prior_native.get("canonical_set_sha256") == canonical_set_sha256
            and prior_native.get("canonical_count") == canonical_count
            and current_version is not None
            and prior_native.get("nuclei_version") == current_version
            and prior_native.get("status") in {"pass", "fail"}
        )
        if reusable:
            native = dict(prior_native)
            native["reused_from_validated_baseline"] = True
        else:
            native["baseline_reuse"] = "rejected-binding-mismatch-or-tool-version-unavailable"

    if requested:
        if not nuclei:
            native["status"] = "tool-missing"
        else:
            with tempfile.TemporaryDirectory(prefix="omni-sada-nuclei-validate-") as temp:
                directory = Path(temp)
                query = (
                    """SELECT a.id,a.content_zlib FROM artifacts a
                    JOIN nuclei_template_identity n ON n.artifact_id=a.id
                    WHERE a.artifact_kind='yaml-detection-template' AND n.is_canonical=1
                    ORDER BY a.id"""
                    if identity_available
                    else "SELECT id,content_zlib FROM artifacts "
                    "WHERE artifact_kind='yaml-detection-template' ORDER BY id"
                )
                parameters: tuple[int, ...] = ()
                if not args.native_all:
                    query += " LIMIT ?"
                    parameters = (requested,)
                native_rows = connection.execute(query, parameters)
                extracted = 0
                for artifact_id, compressed in native_rows:
                    (directory / f"{artifact_id}.yaml").write_bytes(zlib.decompress(compressed))
                    extracted += 1
                log_path = directory / "native-validation.log"
                with log_path.open("wb") as log_handle:
                    try:
                        completed = subprocess.run(
                            [nuclei, "-validate", "-t", str(directory), "-duc", "-nc"],
                            stdout=log_handle,
                            stderr=subprocess.STDOUT,
                            timeout=3600,
                            check=False,
                        )
                        exit_code = completed.returncode
                        status = "pass" if exit_code == 0 else "fail"
                    except subprocess.TimeoutExpired:
                        exit_code = None
                        status = "timeout"
                log_raw = log_path.read_bytes()
                log_text = log_raw.decode("utf-8", errors="replace")
                native.update(
                    {
                        "status": status,
                        "exit_code": exit_code,
                        "extracted": extracted,
                        "output_bytes": len(log_raw),
                        "output_tail": log_text[-10000:],
                        "duplicate_id_warnings": len(
                            re.findall(r"duplicate template ID", log_text, re.I)
                        ),
                    }
                )
    connection.close()

    payload = {
        "schema": 3,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "yaml_artifacts": total,
        "canonical_set_sha256": canonical_set_sha256,
        "signature_inventory": dict(signatures),
        "canonical_searchable_yaml": canonical_count,
        "template_id_inventory": {
            "unique": len(template_ids),
            "missing": missing_ids,
            "duplicate_groups": len(duplicate_ids),
            "duplicate_rows": sum(duplicate_ids.values()),
            "duplicate_samples": dict(duplicate_ids.most_common(1000)),
        },
        "runtime_eligibility": {
            "nuclei_version_policy": "v3.11.0+ skips unsigned JavaScript templates; unsigned code templates are also never default-executable in OMNI-SADA",
            "protocol_inventory": dict(protocols),
            "canonical_unsigned_javascript": sum(
                "javascript" in item["protocols"] for item in runtime_ineligible
            ),
            "canonical_unsigned_code": sum("code" in item["protocols"] for item in runtime_ineligible),
            "canonical_unsigned_javascript_or_code_unique_templates": len(runtime_ineligible),
            "default_execution_eligible": False if runtime_ineligible else None,
            "ineligible_templates": runtime_ineligible,
        },
        "native_validation": native,
        "interpretation": "Native syntax pass is not runtime eligibility or target confirmation. Unsigned JavaScript/code templates are never default-executed; every match still requires product, version, reachability, matcher, authorization and target evidence gates.",
    }
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"

    if args.promote_baseline:
        promotable = (
            native.get("status") == "pass"
            and native.get("scope") == "full-canonical"
            and native.get("extracted") == canonical_count
            and native.get("canonical_set_sha256") == canonical_set_sha256
            and native.get("nuclei_version")
        )
        if not promotable:
            print(rendered, end="")
            print("ERROR full canonical validation did not satisfy baseline promotion gates", file=sys.stderr)
            return 2 if native.get("status") == "tool-missing" else 1
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(rendered, encoding="utf-8", newline="\n")
        writable = sqlite3.connect(database)
        writable.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES('nuclei_canonical_set_sha256',?)",
            (canonical_set_sha256,),
        )
        writable.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES('nuclei_native_validator_version',?)",
            (str(native["nuclei_version"]),),
        )
        writable.commit()
        writable.close()
        manifest_path = pack / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        materials = manifest["statistics"]["materials"]
        materials["nuclei_native_validated"] = native["extracted"]
        materials["nuclei_native_validation_status"] = native["status"]
        materials["nuclei_native_validator"] = Path(str(native["tool"])).name
        materials["nuclei_native_validator_version"] = native["nuclei_version"]
        materials["nuclei_native_canonical_set_sha256"] = canonical_set_sha256
        materials["nuclei_runtime_ineligible_unsigned_js_code"] = len(runtime_ineligible)
        from build_nday_pack import write_pack_docs

        write_pack_docs(pack, manifest["statistics"])
        print(baseline_path)
    elif args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        print(args.output)
    else:
        print(rendered, end="")

    if args.require_nuclei and native.get("status") == "tool-missing":
        return 2
    return 1 if native.get("status") in {"fail", "timeout"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
