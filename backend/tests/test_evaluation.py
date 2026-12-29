import pytest

from evaluation.bench import gateway_overhead, scaling
from evaluation.report import render_report
from evaluation.scenarios import run_all, summarize


@pytest.fixture(scope="module")
def results():
    return run_all()


@pytest.fixture(scope="module")
def summary(results):
    return summarize(results)


def test_no_scenario_errors(summary):
    assert summary["errors"] == []


def test_no_false_alarms_on_benign_workflows(summary):
    assert summary["benign"]["total"] == 5
    assert summary["benign"]["false_alarms"] == 0


def test_every_gateway_attack_is_blocked_and_logged(results):
    for r in (x for x in results if x["category"] == "gateway"):
        assert r["detected"], (r["name"], r["codes"], r["detail"])


def test_full_stack_detects_every_audit_attack(summary):
    assert summary["audit"]["L3"] == summary["audit"]["total"]


def test_each_attack_is_first_caught_by_the_designed_layer(results):
    for r in (x for x in results if x["category"] == "audit"):
        assert r["earliest_layer"] == r["expected"], r["name"]


def test_documented_gap_stays_undetected(summary):
    # If this ever fails, the gap was closed: update the design notes and this test.
    assert summary["known_gaps"]["undetected"] == summary["known_gaps"]["total"]


def test_benchmarks_smoke():
    overhead = gateway_overhead(calls=5)
    assert overhead["gateway"]["n"] == 5
    rows = scaling(sizes=(21,))
    assert rows[0]["findings"] == 0
    assert rows[0]["proof_steps"] >= 1


def test_report_renders(results, summary):
    bench = {"gateway_overhead": gateway_overhead(calls=3), "scaling": scaling(sizes=(21,))}
    meta = {"timestamp_utc": "t", "commit": "c", "python": "p", "platform": "x"}
    text = render_report(meta, results, summary, bench)
    assert "## Summary" in text and "## Performance" in text


def test_gap_acceptance_reports_skips_failures_and_absent_coverage(tmp_path):
    from evaluation.gaps import summarize as gap_summary

    report = tmp_path / "junit.xml"
    report.write_text(
        '<testsuites><testsuite>'
        '<testcase classname="backend.tests.test_persistent_memory" name="database"><skipped/></testcase>'
        '<testcase classname="backend.tests.test_independent_integration" name="verification"><failure/></testcase>'
        '</testsuite></testsuites>',
    )
    grouped = gap_summary(report)
    assert grouped["G6"] == {"result": "incomplete", "tests": 1, "failed": 0, "skipped": 1, "passed": 0}
    assert grouped["G4"]["result"] == "failed"
    assert grouped["G1"]["result"] == "not_run"