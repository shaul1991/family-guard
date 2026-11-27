#!/usr/bin/env python3
"""
Read-only ADB tool: extracts installed 3rd-party package names and their
signing certificate SHA-256 fingerprints from a connected Android device,
then cross-checks them against registry/registry.json.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = ROOT / "registry.json"


def adb(serial: str, *args: str) -> str:
    cmd = ["adb", "-s", serial, *args]
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
    return out


def extract_cert_sha256(serial: str, pkg: str) -> list[str]:
    # Try dumpsys package signing details first (works without pulling APK)
    dump = adb(serial, "shell", "dumpsys", "package", pkg)
    # Android 9+ dumpsys prints hex signatures or SHA-256; pull APK path if needed
    path_out = adb(serial, "shell", "pm", "path", pkg).strip().splitlines()
    apk_path = None
    for line in path_out:
        if line.startswith("package:"):
            p = line.split("package:", 1)[1].strip()
            if p.endswith("base.apk") or apk_path is None:
                apk_path = p
    if not apk_path:
        return []

    # Pull base.apk to /tmp? Better: inspect via apksigner or keytool on pulled temp file in /tmp
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        local_apk = Path(td) / "base.apk"
        subprocess.run(
            ["adb", "-s", serial, "pull", apk_path, str(local_apk)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
        import os
        import shutil

        android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or ""
        apksigner = shutil.which("apksigner")
        if not apksigner and android_home:
            candidates = sorted(Path(android_home).glob("build-tools/*/apksigner"))
            if candidates:
                apksigner = str(candidates[-1])
        if not apksigner:
            raise RuntimeError("apksigner not found. Set ANDROID_HOME or add apksigner to PATH.")

        res = subprocess.run(
            [apksigner, "verify", "--print-certs", str(local_apk)],
            capture_output=True,
            text=True,
        )
        fps = []
        for m in re.finditer(r"SHA-256 digest:\s*([0-9a-fA-F]{64})", res.stdout):
            raw = m.group(1).upper()
            colon = ":".join(raw[i : i + 2] for i in range(0, 64, 2))
            if colon not in fps:
                fps.append(colon)
        return fps


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python3 extract_adb_certs.py <adb-device-serial>", file=sys.stderr)
        return 1
    serial = sys.argv[1]
    registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    reg_map = {a["packageName"]: a for a in registry["apps"]}

    pkgs_raw = adb(serial, "shell", "pm", "list", "packages", "-3").splitlines()
    pkgs = sorted(
        line.split("package:", 1)[1].strip()
        for line in pkgs_raw
        if line.startswith("package:")
    )

    print(f"Device {serial}: found {len(pkgs)} 3rd-party packages.")
    matched, mismatched, blocked, unknown = [], [], [], []

    for pkg in pkgs:
        entry = reg_map.get(pkg)
        if entry is None:
            unknown.append(pkg)
            continue
        certs = extract_cert_sha256(serial, pkg)
        if entry["tier"] == "blocked":
            blocked.append((pkg, certs))
        elif entry["tier"] == "trusted":
            if any(c in entry["certSha256"] for c in certs):
                matched.append((pkg, certs))
            else:
                mismatched.append((pkg, certs, entry["certSha256"]))

    print(f"  [MATCHED trusted + SHA-256] : {len(matched)}")
    for pkg, certs in matched:
        print(f"    OK  {pkg} -> {certs[0][:23]}...")
    print(f"  [MISMATCHED / SPOOF RISK]   : {len(mismatched)}")
    for pkg, certs, expected in mismatched:
        print(f"    !!  {pkg} device={certs} expected={expected}")
    print(f"  [BLOCKED remote control]    : {len(blocked)}")
    for pkg, _ in blocked:
        print(f"    XX  {pkg}")
    print(f"  [UNKNOWN (not in registry)] : {len(unknown)}")
    for pkg in unknown[:15]:
        print(f"    ??  {pkg}")
    if len(unknown) > 15:
        print(f"    ... and {len(unknown) - 15} more")
    return 0


if __name__ == "__main__":
    sys.exit(main())
