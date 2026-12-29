import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from xml.etree import ElementTree

GROUPS = {
    "G1": ("test_checkpoints", "test_evidence_profile"),
    "G2": ("test_chain", "test_issuance_audit"),
    "G3": ("test_delegation", "test_chain"),
    "G4": ("test_independent_integration", "test_independent_authority", "test_evidence_profile"),
    "G5": ("test_memory_guard", "test_gap_integration"),
    "G6": ("test_persistent_memory", "test_agent_memory_postgres", "test_gap_integration"),
    "G7": ("test_gap_integration", "test_evaluation"),
}


def summarize(xml_path: Path) -> dict:
    cases = ElementTree.parse(xml_path).findall(".//testcase")
    groups = {}
    for gap, modules in GROUPS.items():
        selected = [
            case for case in cases
            if any(module in case.get("classname", "").split(".") for module in modules)
        ]
        failed = sum(case.find("failure") is not None or case.find("error") is not None for case in selected)
        skipped = sum(case.find("skipped") is not None for case in selected)
        groups[gap] = {
            "result": (
                "not_run" if not selected else "failed" if failed
                else "incomplete" if skipped else "passed"
            ),
            "tests": len(selected), "failed": failed, "skipped": skipped,
            "passed": len(selected) - failed - skipped,
        }
    return groups


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate gap controls on the monitored prototype path")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    modules = sorted({module for group in GROUPS.values() for module in group})
    with tempfile.TemporaryDirectory(prefix="ledger-gap-evaluation-") as directory:
        junit = Path(directory) / "results.xml"
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q",
             *[str(root / "backend" / "tests" / f"{module}.py") for module in modules],
             f"--junitxml={junit}"],
            cwd=root, capture_output=True, text=True,
        )
        groups = summarize(junit) if junit.is_file() else {}
        passed = result.returncode == 0 and bool(groups) and all(
            group["result"] == "passed" for group in groups.values()
        )
        report = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "scope": "Monitored prototype controls; test groups overlap. Model outputs and anchors are test doubles.",
            "limitations": [
                "Not a proof of semantic correctness, universal poisoning detection, or host isolation.",
                "Separate local processes do not establish independently administered trust.",
                "Real Besu, external model quality, and deployment network boundaries require separate validation.",
                "PostgreSQL coverage is incomplete without LEDGER_ISOLATED_TEST_DSN.",
            ],
            "passed": passed, "pytest_exit_code": result.returncode, "gaps": groups,
        }
        rendered = json.dumps(report, indent=2)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
        if result.returncode:
            print(result.stdout[-12000:], file=sys.stderr)
            print(result.stderr[-4000:], file=sys.stderr)
        return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
