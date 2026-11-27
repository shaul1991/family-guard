#!/usr/bin/env python3
"""
Family Guard — assetlinks.json SHA-256 Official App Certificate Extractor PoC

Fetches https://<domain>/.well-known/assetlinks.json from Korean major service
domains to verify how many official Android package names and SHA-256 signing
certificate fingerprints can be automatically discovered and cross-checked.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

SHA256_RE = re.compile(r"^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$")

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "seed-domains.json"
OUT_REGISTRY_PATH = ROOT / "registry.json"
OUT_REPORT_PATH = ROOT / "poc-report.json"


def normalize_fingerprint(fp: str) -> str | None:
    cleaned = fp.strip().upper()
    if SHA256_RE.match(cleaned):
        return cleaned
    return None


def fetch_domain(entry: dict) -> dict:
    domain = entry["domain"]
    urls = [
        f"https://{domain}/.well-known/assetlinks.json",
        f"https://www.{domain}/.well-known/assetlinks.json",
    ]
    ctx = ssl.create_default_context()
    last_err = None

    for url in urls:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "FamilyGuard-AssetLinks-PoC/0.1",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw)
                if not isinstance(data, list):
                    last_err = f"Unexpected JSON type from {url}"
                    continue

                apps: dict[str, set[str]] = {}
                for item in data:
                    target = item.get("target") or {}
                    if target.get("namespace") != "android_app":
                        continue
                    pkg = target.get("package_name")
                    fps = target.get("sha256_cert_fingerprints") or []
                    if not pkg or not isinstance(fps, list):
                        continue
                    valid_fps = {
                        nf for fp in fps if isinstance(fp, str) and (nf := normalize_fingerprint(fp))
                    }
                    if valid_fps:
                        apps.setdefault(pkg, set()).update(valid_fps)

                if apps:
                    return {
                        "domain": domain,
                        "label": entry["label"],
                        "category": entry["category"],
                        "status": "ok",
                        "url": url,
                        "apps": {pkg: sorted(fps) for pkg, fps in sorted(apps.items())},
                    }
                last_err = f"No android_app entries in {url}"
        except Exception as exc:
            last_err = f"{url} -> {type(exc).__name__}: {exc}"

    return {
        "domain": domain,
        "label": entry["label"],
        "category": entry["category"],
        "status": "unavailable",
        "error": last_err,
        "apps": {},
    }


def main() -> int:
    seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
    domains = seed["trustedDomains"]
    blocked_apps = seed["blockedRemoteControlApps"]

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(fetch_domain, item) for item in domains]
        for fut in concurrent.futures.as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda r: r["domain"])

    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=9)))
    today = now.strftime("%Y-%m-%d")

    merged_trusted: dict[str, dict] = {}
    for res in results:
        if res["status"] != "ok":
            continue
        for pkg, fps in res["apps"].items():
            if pkg not in merged_trusted:
                merged_trusted[pkg] = {
                    "packageName": pkg,
                    "displayName": f"{res['label']} ({pkg})",
                    "tier": "trusted",
                    "category": res["category"],
                    "certSha256": set(fps),
                    "sourceDomain": res["domain"],
                    "riskTags": [],
                    "verifiedAt": today,
                }
            else:
                merged_trusted[pkg]["certSha256"].update(fps)

    registry_apps = []
    for pkg in sorted(merged_trusted):
        item = merged_trusted[pkg]
        item["certSha256"] = sorted(item["certSha256"])
        registry_apps.append(item)

    for b in blocked_apps:
        registry_apps.append(
            {
                "packageName": b["packageName"],
                "displayName": b["displayName"],
                "tier": "blocked",
                "category": "remote_control",
                "certSha256": [],
                "riskTags": ["remote_control", "phishing_high_risk"],
                "reason": b["reason"],
                "verifiedAt": today,
            }
        )

    registry = {
        "schemaVersion": "1.0.0",
        "revision": now.strftime("%Y.%m.%d.1"),
        "generatedAt": now.isoformat(),
        "apps": registry_apps,
        "sensitiveRules": [
            {
                "id": "samsung_auto_blocker",
                "vendor": "samsung",
                "packageNames": ["com.android.settings", "com.samsung.android.lool"],
                "matchKeywords": ["보안 위험 자동 차단", "Auto Blocker"],
                "action": "require_approval",
            },
            {
                "id": "accessibility_settings",
                "vendor": "all",
                "packageNames": ["com.android.settings"],
                "matchKeywords": ["접근성", "설치된 앱", "Accessibility"],
                "action": "require_approval",
            },
            {
                "id": "device_admin_settings",
                "vendor": "all",
                "packageNames": ["com.android.settings"],
                "matchKeywords": ["기기 관리자", "디바이스 관리자", "Device admin"],
                "action": "require_approval",
            },
            {
                "id": "unknown_sources_settings",
                "vendor": "all",
                "packageNames": ["com.android.settings"],
                "matchKeywords": ["출처를 알 수 없는 앱", "Install unknown apps"],
                "action": "require_approval",
            },
            {
                "id": "apk_installer",
                "vendor": "all",
                "packageNames": [
                    "com.google.android.packageinstaller",
                    "com.android.packageinstaller",
                    "com.samsung.android.packageinstaller",
                ],
                "matchKeywords": ["설치", "Install"],
                "action": "require_approval",
            },
        ],
    }

    OUT_REGISTRY_PATH.write_text(
        json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    ok_domains = [r for r in results if r["status"] == "ok"]
    failed_domains = [r for r in results if r["status"] != "ok"]
    report = {
        "generatedAt": now.isoformat(),
        "totalDomainsChecked": len(results),
        "succeededDomains": len(ok_domains),
        "failedDomains": len(failed_domains),
        "discoveredTrustedPackages": len(merged_trusted),
        "blockedRemoteControlPackages": len(blocked_apps),
        "details": results,
    }
    OUT_REPORT_PATH.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    print(
        f"Checked {len(results)} domains: {len(ok_domains)} OK, {len(failed_domains)} unavailable."
    )
    print(f"Discovered {len(merged_trusted)} unique trusted packages with official SHA-256 certs.")
    for r in ok_domains:
        print(f"  [OK] {r['domain']} ({r['label']}): {len(r['apps'])} pkg(s) -> {', '.join(r['apps'].keys())}")
    for r in failed_domains:
        print(f"  [--] {r['domain']} ({r['label']}): {r['error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
