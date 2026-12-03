#!/usr/bin/env -S python3 -I
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks runner readiness and evidence, and records a run's outcome with hashes of its collected artifacts.
# Holds: Missing or invalid required evidence cannot produce a successful outcome, even when the check returned zero.

import hashlib
import json
import math
from pathlib import Path
import sys


def ready(status):
    return (isinstance(status, dict) and status.get("state") == "active"
            and status.get("storage") == "healthy" and not status.get("worker_stalled", True))


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def finish(root, execution_exit, diagnostic):
    problems = []
    result_path = root / "check/result.txt"
    result = result_path.read_text().splitlines() if result_path.is_file() else []
    verdict = result[0].partition(":")[0] if result else "incomplete"
    if verdict not in ("pass", "info", "fail", "incomplete"):
        verdict = "incomplete"
    if execution_exit:
        problems.append(f"execution or cleanup exited {execution_exit}")
    if verdict not in ("pass", "info"):
        problems.append("check did not report pass or info")
    for name in ("status-before.json", "status.json", "jails.json"):
        try:
            payload = json.loads((root / name).read_text())
            if name.startswith("status") and not ready(payload):
                problems.append(f"{name}: daemon not active with healthy storage and worker")
        except (OSError, ValueError):
            problems.append(f"{name}: missing or invalid JSON")
    metrics = root / "metrics.txt"
    values = {}
    try:
        for line in metrics.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            name, value = line.rsplit(" ", 1)
            number = float(value)
            if not math.isfinite(number):
                raise ValueError("non-finite sample")
            values[name] = number
        if values.get("fail2zig_up") != 1:
            problems.append("metrics.txt: fail2zig_up missing")
        if diagnostic:
            if not any(name.startswith("f2z_diag_build_info{") for name in values):
                problems.append("metrics.txt: diagnostic series missing")
            if values.get("f2z_diag_snapshot_available") != 1 or values.get("f2z_diag_snapshot_age_seconds", math.inf) > 5:
                problems.append("metrics.txt: diagnostic snapshot unavailable or older than five real seconds")
            if values.get("f2z_diag_journal_enabled") != 1 or values.get("f2z_diag_journal_write_failures_total") != 0:
                problems.append("metrics.txt: diagnostic journal unavailable or failed")
    except (OSError, ValueError):
        problems.append("metrics.txt: missing or invalid samples")
    if diagnostic:
        try:
            with (root / "fail2zig-diag.jsonl").open() as journal:
                kinds = {json.loads(line)["type"] for line in journal if line.strip()}
            if not {"start", "summary"}.issubset(kinds):
                problems.append("diagnostic journal lacks start or summary")
        except (OSError, ValueError, KeyError, TypeError):
            problems.append("diagnostic journal missing or invalid")
        try:
            clock = json.loads((root / "clock.json").read_text())
            if not isinstance(clock, dict) or "rate" not in clock:
                problems.append("clock.json: clock rate missing")
        except (OSError, ValueError):
            problems.append("clock.json: missing or invalid JSON")
    artifacts = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name not in ("outcome.json", "summary.md", "diag-run.log"):
            artifacts[str(path.relative_to(root))] = {"bytes": path.stat().st_size, "sha256": digest(path)}
    outcome = {"outcome": "fail" if verdict == "fail" else "incomplete" if problems else verdict,
               "check_result": result[0] if result else None, "execution_exit": execution_exit,
               "problems": problems, "artifacts": artifacts}
    (root / "outcome.json").write_text(json.dumps(outcome, indent=2) + "\n")
    print(outcome["outcome"] + (": " + "; ".join(problems) if problems else ""))
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "ready":
        try:
            sys.exit(0 if ready(json.load(sys.stdin)) else 1)
        except (ValueError, TypeError):
            sys.exit(1)
    if len(sys.argv) == 5 and sys.argv[1] == "finish":
        sys.exit(finish(Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4] == "yes"))
    sys.exit("usage: evidence.py ready | finish RUN EXECUTION_EXIT yes|no")
