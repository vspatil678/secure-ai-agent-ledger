import argparse
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from evaluation.bench import run_benchmarks
from evaluation.report import render_report
from evaluation.scenarios import run_all, summarize


def _commit() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5, check=True,
        ).stdout.strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the attack and performance evaluation")
    parser.add_argument("--calls", type=int, default=300, help="gateway calls to time")
    parser.add_argument("--postgres", action="store_true", help="also time PostgreSQL storage")
    parser.add_argument("--chain", action="store_true", help="also time anchoring on Besu")
    parser.add_argument("--out", default="evaluation/results")
    args = parser.parse_args()

    results = run_all()
    summary = summarize(results)
    bench = run_benchmarks(calls=args.calls, postgres=args.postgres, chain=args.chain)
    meta = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "commit": _commit(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "calls": args.calls,
        "postgres": args.postgres,
        "chain": args.chain,
    }

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(
        json.dumps({"meta": meta, "summary": summary, "scenarios": results, "benchmarks": bench}, indent=2),
        encoding="utf-8",
    )
    (out / "report.md").write_text(render_report(meta, results, summary, bench), encoding="utf-8")

    print(f"Scenarios run: {summary['scenario_count']} (errors: {len(summary['errors'])})")
    print(f"Benign false alarms:      {summary['benign']['false_alarms']}/{summary['benign']['total']}")
    print(f"Gateway attacks blocked:  {summary['gateway']['blocked_and_logged']}/{summary['gateway']['total']}")
    for layer in ("L1", "L2", "L3"):
        print(f"Audit attacks detected {layer}: {summary['audit'][layer]}/{summary['audit']['total']}")
    print(f"Known gaps undetected:    {summary['known_gaps']['undetected']}/{summary['known_gaps']['total']}")
    print(f"Report written to {out / 'report.md'}")


if __name__ == "__main__":
    main()