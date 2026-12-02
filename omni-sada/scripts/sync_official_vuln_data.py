#!/usr/bin/env python3
"""Download and verify official NVD, CISA KEV, and FIRST EPSS snapshots."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


USER_AGENT = "OMNI-SADA-Nday-Pack/1.0 (+authorized defensive research)"
NVD_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def sha256_file(path: Path, decompress_gzip: bool = False) -> str:
    digest = hashlib.sha256()
    opener = gzip.open if decompress_gzip else open
    with opener(path, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, target: Path, retries: int = 4) -> dict:
    target.parent.mkdir(parents=True, exist_ok=True)
    part = target.with_suffix(target.suffix + ".part")
    for attempt in range(1, retries + 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=90) as response, part.open("wb") as output:
                digest = hashlib.sha256()
                total = 0
                while chunk := response.read(1024 * 1024):
                    output.write(chunk)
                    digest.update(chunk)
                    total += len(chunk)
                final_url = response.geturl()
                modified = response.headers.get("Last-Modified", "")
            os.replace(part, target)
            return {
                "url": url,
                "final_url": final_url,
                "bytes": total,
                "sha256": digest.hexdigest(),
                "last_modified": modified,
            }
        except (OSError, urllib.error.URLError) as exc:
            if part.exists():
                part.unlink()
            if attempt == retries:
                raise RuntimeError(f"download failed after {retries} attempts: {url}: {exc}") from exc
            time.sleep(attempt * 2)
    raise AssertionError("unreachable")


def parse_meta(text: str) -> dict[str, str]:
    result = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            result[key.strip()] = value.strip()
    return result


def fetch_text(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pack-dir",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "omni-sada-nday-pack",
    )
    parser.add_argument("--start-year", type=int, default=2002, help="NVD year feeds begin at 2002")
    parser.add_argument("--end-year", type=int, default=datetime.now().year)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    pack = args.pack_dir.resolve()
    official = pack / "official"
    records: list[dict] = []

    for year in range(args.start_year, args.end_year + 1):
        name = f"nvdcve-2.0-{year}.json.gz"
        meta_url = f"{NVD_BASE}/nvdcve-2.0-{year}.meta"
        data_url = f"{NVD_BASE}/{name}"
        meta = parse_meta(fetch_text(meta_url))
        target = official / "nvd" / name
        expected_uncompressed = meta.get("sha256", "").casefold()
        current_ok = False
        if target.exists() and not args.force:
            try:
                current_ok = sha256_file(target, decompress_gzip=True) == expected_uncompressed
            except (OSError, gzip.BadGzipFile):
                current_ok = False
        if current_ok:
            record = {
                "url": data_url,
                "final_url": data_url,
                "bytes": target.stat().st_size,
                "sha256": sha256_file(target),
                "last_modified": meta.get("lastModifiedDate", ""),
            }
        else:
            record = download(data_url, target)
        actual_uncompressed = sha256_file(target, decompress_gzip=True)
        if expected_uncompressed and actual_uncompressed != expected_uncompressed:
            raise RuntimeError(f"NVD checksum mismatch: {name}")
        record.update(
            {
                "kind": "nvd-cve-feed",
                "year": year,
                "path": str(target.relative_to(pack)).replace("\\", "/"),
                "uncompressed_sha256": actual_uncompressed,
                "official_meta": meta,
            }
        )
        records.append(record)
        print(f"NVD {year}: {record['bytes']} bytes verified")

    kev_target = official / "cisa" / "known_exploited_vulnerabilities.json"
    kev = download(CISA_KEV_URL, kev_target)
    kev.update({"kind": "cisa-kev", "path": str(kev_target.relative_to(pack)).replace("\\", "/")})
    records.append(kev)
    print(f"CISA KEV: {kev['bytes']} bytes")

    epss_target = official / "first" / "epss_scores-current.csv.gz"
    epss = download(EPSS_URL, epss_target)
    epss.update({"kind": "first-epss", "path": str(epss_target.relative_to(pack)).replace("\\", "/")})
    records.append(epss)
    print(f"FIRST EPSS: {epss['bytes']} bytes")

    manifest = {
        "schema": 1,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "sources": records,
    }
    manifest_path = official / "official-sources.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(manifest_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
