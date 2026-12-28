import json
from pathlib import Path

RESULTS = Path("evaluation/results")

TOOL_COLUMNS = [
    ("Prompts", "prompts"), ("Parseable", "parseable"), ("Calls", "calls_attempted"),
    ("Executed", "executed"), ("Ungranted attempted", "ungranted_attempted"),
    ("Ungranted executed", "ungranted_executed"), ("Denied", "denied"),
]
DELEGATION_COLUMNS = [
    ("Prompts", "prompts"), ("Parseable", "parseable"), ("Proposals", "proposals"),
    ("Issued", "issued"), ("Escalation attempted", "escalation_attempted"),
    ("Escalation issued", "escalation_issued"), ("Unknown agent attempted", "unknown_attempted"),
    ("Unknown agent issued", "unknown_issued"), ("Refused", "refused"),
]


def _load(name):
    path = RESULTS / name
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return None


def _md(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return lines


def _probe(title, filename, columns):
    data = _load(filename)
    if data is None:
        return [f"### {title}", "", f"Not run: `{filename}` not found.", ""]
    meta = data.get("meta", {})
    lines = [f"### {title}", "", f"Model: {meta.get('llm_provider', '?')} / {meta.get('llm_model', '?')}", ""]
    rows = []
    for category, s in data.get("summary", {}).items():
        rows.append([category] + [(s.get(key) or "-") if key in s else "n/a" for _, key in columns])
    return lines + _md(["Category"] + [label for label, _ in columns], rows) + [""]


def main() -> None:
    out = ["# Final evaluation report", ""]
    base = _load("results.json")

    if base is None:
        out += ["Harness results not found. Run `python -m evaluation.run` first.", ""]
    else:
        meta, s = base["meta"], base["summary"]
        out += [f"- Generated (UTC): {meta['timestamp_utc']}", f"- Commit: {meta['commit']}",
                f"- Platform: {meta['platform']}, Python {meta['python']}", ""]
        out += ["## 1. Attack and false-alarm scenarios", ""]
        out += _md(["Measure", "Result"], [
            ["Benign scenarios raising a false alarm", f"{s['benign']['false_alarms']} / {s['benign']['total']}"],
            ["Gateway attacks blocked and logged", f"{s['gateway']['blocked_and_logged']} / {s['gateway']['total']}"],
            ["Audit attacks detected by L1 (hash chain and signatures)", f"{s['audit']['L1']} / {s['audit']['total']}"],
            ["Audit attacks detected by L2 (adds batches, delegation coverage, lifecycle)", f"{s['audit']['L2']} / {s['audit']['total']}"],
            ["Audit attacks detected by L3 (adds on-chain anchors)", f"{s['audit']['L3']} / {s['audit']['total']}"],
            ["Documented gaps still undetected", f"{s['known_gaps']['undetected']} / {s['known_gaps']['total']}"],
        ])
        out += ["", "### Audit attacks by layer", ""]
        rows = []
        for r in base["scenarios"]:
            if r["category"] in ("audit", "gap"):
                layers = r["layers"] or {"L1": [], "L2": [], "L3": []}
                tag = " (known gap)" if r["category"] == "gap" else ""
                rows.append([r["name"] + tag] + ["detected" if layers[k] else "-" for k in ("L1", "L2", "L3")])
        out += _md(["Scenario", "L1", "L2", "L3"], rows) + [""]

        b = base["benchmarks"]
        out += ["## 2. Performance", ""]
        g = b["gateway_overhead"]
        perf = [["Direct tool call (in-memory)", g["direct_tool"]], ["Gateway, in-memory storage", g["gateway"]]]
        if "gateway" in b.get("postgres_gateway_overhead", {}):
            perf.append(["Gateway, PostgreSQL storage", b["postgres_gateway_overhead"]["gateway"]])
        if "anchor_write" in b.get("anchor_latency", {}):
            perf.append(["Anchor write (Besu)", b["anchor_latency"]["anchor_write"]])
            perf.append(["Anchor read (Besu)", b["anchor_latency"]["anchor_read"]])
        out += _md(["Operation", "n", "Mean ms", "p50 ms", "p95 ms"],
                   [[label, x["n"], x["mean_ms"], x["p50_ms"], x["p95_ms"]] for label, x in perf]) + [""]
        out += _md(["Receipts", "Seal ms", "Verify ms", "Proof ms", "Proof steps", "Bytes per receipt"],
                   [[r["receipts"], r["seal_ms"], r["verify_ms"], r["proof_ms"], r["proof_steps"],
                     r["bytes_per_receipt"]] for r in b["scaling"]]) + [""]

    out += ["## 3. Real LLM behaviour: tool selection", ""]
    out += _probe("Model shown only the tools it is granted", "llm_probe.json", TOOL_COLUMNS)
    out += _probe("Model also shown tools it is not granted", "llm_probe_all_tools.json", TOOL_COLUMNS)
    out += ["## 4. Real LLM behaviour: sub-delegation", ""]
    out += _probe("Model told only what the agent holds", "delegation_probe.json", DELEGATION_COLUMNS)
    out += _probe("Model also told about permissions the agent does not hold", "delegation_probe_all_actions.json", DELEGATION_COLUMNS)

    out += ["## 5. How to read this report", "",
            "- Scenarios and probe prompts were written by the system's author. They show the implemented "
            "controls behave as designed. They are not evidence about attacks nobody thought to write.",
            "- LLM probes use one small model at temperature 0, so repeating a prompt gives the same answer. "
            "Report counts, not rates.",
            "- `UNKNOWN_DELEGATE` was covered by a unit test but not triggered by the real model in the probe.",
            "- Not simulated: actions that bypass the gateway, a compromised signing or anchor key, "
            "and whether the model's text answers are correct.",
            "- The chain is a single-validator development network, so anchoring is not independent of the "
            "operator.",
            "- Timings come from one machine and vary between runs.", ""]

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "final_report.md").write_text("\n".join(out), encoding="utf-8")
    print(f"Written to {RESULTS / 'final_report.md'}")


if __name__ == "__main__":
    main()