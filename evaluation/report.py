LAYER_TITLES = {
    "L1": "Hash chain + signatures",
    "L2": "+ batches + delegation coverage",
    "L3": "+ on-chain anchors",
}


def _stat_row(label, stats):
    return f"| {label} | {stats['n']} | {stats['mean_ms']} | {stats['p50_ms']} | {stats['p95_ms']} |"


def render_report(meta: dict, results: list, summary: dict, bench: dict) -> str:
    s = summary
    out = ["# Evaluation report", ""]
    out += [f"- Generated (UTC): {meta['timestamp_utc']}", f"- Commit: {meta['commit']}",
            f"- Python: {meta['python']} on {meta['platform']}",
            "- Scenario storage: in-memory stores and keys; anchors via an in-memory "
            "model of the contract rules", ""]

    out += ["## Summary", "", "| Measure | Result |", "|---|---|",
            f"| Benign scenarios raising a false alarm | {s['benign']['false_alarms']} / {s['benign']['total']} |",
            f"| Gateway attacks blocked and logged | {s['gateway']['blocked_and_logged']} / {s['gateway']['total']} |"]
    for layer in ("L1", "L2", "L3"):
        out.append(f"| Audit attacks detected by {layer} ({LAYER_TITLES[layer]}) | {s['audit'][layer]} / {s['audit']['total']} |")
    out += [f"| Documented gaps still undetected | {s['known_gaps']['undetected']} / {s['known_gaps']['total']} |", ""]
    if s["errors"]:
        out += [f"**Scenarios that errored:** {', '.join(s['errors'])}", ""]

    out += ["## Gateway attacks", "", "| Scenario | Expected code | Observed | Blocked and logged |", "|---|---|---|---|"]
    for r in (x for x in results if x["category"] == "gateway"):
        out.append(f"| {r['name']} | {r['expected']} | {', '.join(r['codes'])} | {'yes' if r['detected'] else 'NO'} |")

    out += ["", "## Audit-tampering attacks", "",
            "| Scenario | L1 | L2 | L3 | Findings at L3 |", "|---|---|---|---|---|"]
    for r in (x for x in results if x["category"] in ("audit", "gap")):
        layers = r["layers"] or {"L1": [], "L2": [], "L3": []}
        marks = ["detected" if layers[k] else "-" for k in ("L1", "L2", "L3")]
        tag = " (known gap)" if r["category"] == "gap" else ""
        out.append(f"| {r['name']}{tag} | {marks[0]} | {marks[1]} | {marks[2]} | {', '.join(layers['L3']) or '-'} |")

    out += ["", "## Benign scenarios", "", "| Scenario | False alarm | Findings |", "|---|---|---|"]
    for r in (x for x in results if x["category"] == "benign"):
        out.append(f"| {r['name']} | {'YES' if r['detected'] else 'no'} | {', '.join(r['codes']) or '-'} |")

    out += ["", "## Performance", ""]
    g = bench["gateway_overhead"]
    out += ["### Gateway overhead (in-memory storage)", "",
            "| Path | Calls | Mean ms | p50 ms | p95 ms |", "|---|---|---|---|---|",
            _stat_row("Direct tool call", g["direct_tool"]),
            _stat_row("Gateway (authorize + 2 signed receipts)", g["gateway"])]
    if "postgres_gateway_overhead" in bench:
        p = bench["postgres_gateway_overhead"]
        out += ["", "### Gateway overhead (PostgreSQL storage)", ""]
        if "error" in p:
            out.append(f"Not measured: {p['error']}")
        else:
            out += ["| Path | Calls | Mean ms | p50 ms | p95 ms |", "|---|---|---|---|---|",
                    _stat_row("Gateway", p["gateway"])]
    if "anchor_latency" in bench:
        a = bench["anchor_latency"]
        out += ["", "### Anchoring on Besu", ""]
        if "error" in a:
            out.append(f"Not measured: {a['error']}")
        else:
            out += ["| Operation | Runs | Mean ms | p50 ms | p95 ms |", "|---|---|---|---|---|",
                    _stat_row("Anchor write", a["anchor_write"]),
                    _stat_row("Anchor read", a["anchor_read"])]

    out += ["", "### Sealing, verification and storage", "",
            "| Receipts | Seal ms | Verify ms | Proof ms | Proof steps | Bytes per receipt | Findings |",
            "|---|---|---|---|---|---|---|"]
    for row in bench["scaling"]:
        out.append(f"| {row['receipts']} | {row['seal_ms']} | {row['verify_ms']} | {row['proof_ms']} | "
                   f"{row['proof_steps']} | {row['bytes_per_receipt']} | {row['findings']} |")

    out += ["", "## How to read these results", "",
            "- The scenarios were written by the system's author. A 100% rate here shows the "
            "implemented controls behave as designed. It is not evidence about attacks nobody "
            "thought to write.",
            "- Gateway-bypass actions and a compromised anchor key plus signing keys cannot be "
            "simulated inside this harness and are out of scope.",
            "- Timings come from one machine and vary between runs.", ""]
    return "\n".join(out)