#!/usr/bin/env python3
"""Incrementally update local NVD records by last-modified time without rebuilding local artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.dont_write_bytecode = True


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "OMNI-SADA-Nday-Incremental/1.0"


def parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def api_json(parameters: dict[str, str], api_key: str | None) -> tuple[dict, str]:
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    request = urllib.request.Request(NVD_API + "?" + urllib.parse.urlencode(parameters), headers=headers)
    with urllib.request.urlopen(request, timeout=90) as response:
        raw = response.read()
        return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


def rebuild_fts(connection: sqlite3.Connection) -> None:
    connection.execute("DROP TABLE vulnerability_fts")
    connection.execute("CREATE VIRTUAL TABLE vulnerability_fts USING fts5(cve_id,description,products,cwes,content='')")
    for rowid, cve, description, products, cwes in connection.execute(
        "SELECT rowid,cve_id,description,products_json,cwes_json FROM vulnerabilities"
    ):
        connection.execute(
            "INSERT INTO vulnerability_fts(rowid,cve_id,description,products,cwes) VALUES(?,?,?,?,?)",
            (rowid, cve, description, " ".join(json.loads(products)), " ".join(json.loads(cwes))),
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack-dir", type=Path, default=Path(__file__).resolve().parents[2] / "omni-sada-nday-pack")
    parser.add_argument("--since", required=True, help="ISO-8601 start time")
    parser.add_argument("--until", default=datetime.now(timezone.utc).isoformat())
    parser.add_argument("--dry-run", action="store_true", help="Show time windows without network or database writes")
    parser.add_argument("--api-key-env", default="NVD_API_KEY")
    args = parser.parse_args()
    start = parse_time(args.since); end = parse_time(args.until)
    if end <= start:
        parser.error("--until must be after --since")
    windows = []
    cursor = start
    while cursor < end:
        window_end = min(end, cursor + timedelta(days=119, hours=23))
        windows.append((cursor, window_end)); cursor = window_end + timedelta(milliseconds=1)
    if args.dry_run:
        print(json.dumps({"windows": [[a.isoformat(), b.isoformat()] for a, b in windows]}, indent=2)); return 0
    pack = args.pack_dir.resolve(); database = pack / "catalog.sqlite3"
    if not database.exists():
        parser.error(f"Nday pack not found: {database}")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from build_nday_pack import extract_nvd
    api_key = os.environ.get(args.api_key_env)
    delay = 0.7 if api_key else 6.0
    updates = []
    affected: dict[str, dict] = {}
    page_audit = []
    for window_start, window_end in windows:
        index = 0
        while True:
            params = {
                "lastModStartDate": window_start.isoformat(timespec="milliseconds"),
                "lastModEndDate": window_end.isoformat(timespec="milliseconds"),
                "resultsPerPage": "2000", "startIndex": str(index),
            }
            payload, response_sha256 = api_json(params, api_key)
            page_items = payload.get("vulnerabilities", [])
            page_audit.append({
                "window_start": window_start.isoformat(), "window_end": window_end.isoformat(),
                "start_index": index, "records": len(page_items),
                "total_results": payload.get("totalResults", 0),
                "response_sha256": response_sha256,
            })
            for item in page_items:
                row = extract_nvd(item)
                if not row:
                    continue
                updates.append(row)
                affected[row["cve_id"]] = {
                    "cve_id": row["cve_id"], "modified": row["modified"],
                    "record_sha256": hashlib.sha256(
                        json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest(),
                }
            index += len(page_items)
            if index >= payload.get("totalResults", 0):
                break
            time.sleep(delay)
        time.sleep(delay)
    connection = sqlite3.connect(database)
    statement = """INSERT INTO vulnerabilities
    (cve_id,source,status,published,modified,description,products_json,versions_json,cwes_json,cvss_json,references_json,trust_score)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
    source=excluded.source,status=excluded.status,published=excluded.published,modified=excluded.modified,
    description=excluded.description,products_json=excluded.products_json,versions_json=excluded.versions_json,
    cwes_json=excluded.cwes_json,cvss_json=excluded.cvss_json,references_json=excluded.references_json,
    trust_score=excluded.trust_score"""
    for row in updates:
        connection.execute(statement, (
            row["cve_id"], "NVD CVE API 2.0 feed", row["status"], row["published"], row["modified"],
            row["description"], json.dumps(row["products"], ensure_ascii=False),
            json.dumps(row["versions"], ensure_ascii=False), json.dumps(row["cwes"], ensure_ascii=False),
            json.dumps(row["cvss"], ensure_ascii=False), json.dumps(row["references"], ensure_ascii=False), 95,
        ))
    rebuild_fts(connection); connection.commit()
    nvd_total = connection.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
    connection.close()
    report = {
        "schema": 2, "source": NVD_API, "since": start.isoformat(), "until": end.isoformat(),
        "records_received": len(updates), "unique_cves": len({row['cve_id'] for row in updates}),
        "api_key_used": bool(api_key), "nvd_records_after": nvd_total,
        "affected_cves": [affected[key] for key in sorted(affected)],
        "response_pages": page_audit,
    }
    target = pack / "audit" / f"incremental-sync-{end.strftime('%Y%m%dT%H%M%SZ')}.json"
    target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    manifest_path = pack / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["statistics"]["official"]["nvd_records"] = nvd_total
    from build_nday_pack import write_pack_docs
    write_pack_docs(pack, manifest["statistics"])
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
