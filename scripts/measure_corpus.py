#!/usr/bin/env python3
"""Measure the Labyrinth corpus: per-case pass/fail + analysis cost.

Wraps `minotaur labyrinth verify-corpus --rules rules --tests tests --json <out>`
(Minotaur#308) and prints a reproducible summary table. Exits non-zero when any
case fails, so CI can gate on it; the JSON report is the machine-readable feed
for the article measurement amendments (Minotaur#246 LAB track, Labyrinth #4/#5).

Usage:
    python3 scripts/measure_corpus.py --cli <path-to-Minoteur.Cli.dll> [--json-out results/coverage-matrix.json]
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True, help="path to Minotaur.Cli.dll (Release build)")
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--tests", default="tests")
    ap.add_argument("--json-out", default="results/coverage-matrix.json")
    args = ap.parse_args()

    out = Path(args.json_out)
    out.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        "dotnet", args.cli, "labyrinth", "verify-corpus",
        "--rules", args.rules, "--tests", args.tests, "--json", str(out),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    sys.stdout.write(proc.stdout)
    if proc.returncode not in (0, 1):  # 0 = all pass, 1 = findings (some cases fail) — LabyrinthExitCodes
        sys.stderr.write(proc.stderr)
        return proc.returncode

    report = json.loads(out.read_text())
    rows = report["results"]
    passed = sum(1 for r in rows if r["status"] == "pass")
    print(f"\n== coverage matrix: {passed}/{report['cases']} cases pass, "
          f"total {report['totalDurationMs'] / 1000:.2f}s ==")
    for r in rows:
        mark = "PASS" if r["status"] == "pass" else f"FAIL ({r.get('error') or 'no finding'})"
        print(f"  {mark:12s} {r['durationMs']:8.1f} ms  {r['case']}")
    return 0 if report["failures"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
