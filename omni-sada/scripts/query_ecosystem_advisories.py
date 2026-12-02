#!/usr/bin/env python3
"""Query official OSV and GitHub-reviewed advisories for one dependency."""

from __future__ import annotations

import argparse
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


OSV_URL = "https://api.osv.dev/v1/query"
GHSA_URL = "https://api.github.com/advisories"
GHSA_ECOSYSTEM = {
    "Maven": "maven", "npm": "npm", "PyPI": "pip", "NuGet": "nuget", "Go": "go",
    "crates.io": "rust", "RubyGems": "rubygems", "Packagist": "composer", "Hex": "erlang",
    "Pub": "pub", "SwiftURL": "swift",
}
USER_AGENT = "OMNI-SADA-Ecosystem-Advisories/1.0"


def request_json(url: str, data: dict | None = None) -> object:
    body = json.dumps(data).encode("utf-8") if data is not None else None
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json, application/json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    request = urllib.request.Request(url, data=body, headers=headers, method="POST" if body else "GET")
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ecosystem", help="OSV ecosystem, e.g. Maven, npm, PyPI, Go or crates.io")
    parser.add_argument("package", help="Canonical ecosystem package name")
    parser.add_argument("--version")
    parser.add_argument("--detail", action="store_true")
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    osv_query = {"package": {"ecosystem": args.ecosystem, "name": args.package}}
    if args.version:
        osv_query["version"] = args.version
    osv = request_json(OSV_URL, osv_query)
    ghsa_params = {"type": "reviewed", "per_page": "100"}
    ghsa_ecosystem = GHSA_ECOSYSTEM.get(args.ecosystem)
    if ghsa_ecosystem:
        ghsa_params["ecosystem"] = ghsa_ecosystem
        ghsa_params["affects"] = f"{args.package}@{args.version}" if args.version else args.package
    ghsa_url = GHSA_URL + "?" + urllib.parse.urlencode(ghsa_params)
    ghsa_rows = request_json(ghsa_url) if ghsa_ecosystem else []
    package_fold = args.package.casefold()
    ghsa = [
        row for row in ghsa_rows
        if any(
            str(item.get("package", {}).get("name", "")).casefold() == package_fold
            for item in row.get("vulnerabilities", [])
        )
    ]
    osv_rows = osv.get("vulns", []) if isinstance(osv, dict) else []
    if not args.detail:
        osv_rows = [
            {
                "id": row.get("id"), "aliases": row.get("aliases", []), "summary": row.get("summary", ""),
                "modified": row.get("modified"), "published": row.get("published"),
                "severity": row.get("severity", []),
                "affected": [item for item in row.get("affected", []) if str(item.get("package", {}).get("name", "")).casefold() == package_fold],
            }
            for row in osv_rows
        ]
        ghsa = [
            {
                "ghsa_id": row.get("ghsa_id"), "cve_id": row.get("cve_id"), "summary": row.get("summary"),
                "severity": row.get("severity"), "published_at": row.get("published_at"),
                "updated_at": row.get("updated_at"), "withdrawn_at": row.get("withdrawn_at"),
                "vulnerabilities": [item for item in row.get("vulnerabilities", []) if str(item.get("package", {}).get("name", "")).casefold() == package_fold],
            }
            for row in ghsa
        ]
    payload = {
        "schema": 1,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "query": {"ecosystem": args.ecosystem, "package": args.package, "version": args.version},
        "policy": "official ecosystem candidates; version and reachability validation required",
        "version_filtering": "OSV evaluates the supplied version; GitHub rows are package candidates and require range evaluation",
        "sources": {"osv": OSV_URL, "github_reviewed_advisories": GHSA_URL},
        "osv": osv_rows,
        "github_reviewed": ghsa,
    }
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.cache_dir:
        safe = "-".join(part for part in f"{args.ecosystem}-{args.package}-{args.version or 'all'}".replace("/", "-").split() if part)
        cache = args.cache_dir.resolve() / (safe[:180] + ".json")
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(rendered, encoding="utf-8", newline="\n")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        print(args.output)
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
