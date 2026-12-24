import json
import statistics
import time
from math import ceil

from audit.verifier import verify_all
from evaluation.world import Env
from gateway.tools import word_count


def _pct(values, p):
    ordered = sorted(values)
    return ordered[max(0, ceil(p / 100 * len(ordered)) - 1)]


def _stats_ms(ns_values):
    ms = [v / 1e6 for v in ns_values]
    return {
        "n": len(ms),
        "mean_ms": round(statistics.fmean(ms), 4),
        "p50_ms": round(_pct(ms, 50), 4),
        "p95_ms": round(_pct(ms, 95), 4),
    }


def gateway_overhead(calls=300, backend="memory"):
    env = Env(backend=backend)
    parent = env.root_grant()
    for _ in range(5):  # warm-up
        env.call([parent])

    direct, gated = [], []
    for _ in range(calls):
        start = time.perf_counter_ns()
        word_count({"text": "a b c"})
        direct.append(time.perf_counter_ns() - start)

        start = time.perf_counter_ns()
        result = env.call([parent])
        gated.append(time.perf_counter_ns() - start)
        if result.status != "executed":
            raise RuntimeError("benchmark call was not executed")

    return {"backend": backend, "direct_tool": _stats_ms(direct), "gateway": _stats_ms(gated)}


def scaling(sizes=(100, 500, 1000)):
    rows = []
    for size in sizes:
        env = Env()
        parent = env.root_grant()
        for _ in range(max(1, (size - 1) // 2)):
            env.call([parent])
        receipts = env.log.get_workflow(env.wf)

        start = time.perf_counter_ns()
        env.store.seal(env.wf)
        seal_ns = time.perf_counter_ns() - start
        batches = env.store.get_batches(env.wf)

        start = time.perf_counter_ns()
        findings = verify_all(receipts, batches)
        verify_ns = time.perf_counter_ns() - start

        start = time.perf_counter_ns()
        proof = env.store.prove(env.wf, len(receipts) // 2)
        proof_ns = time.perf_counter_ns() - start

        total_bytes = sum(len(json.dumps(r, separators=(",", ":")).encode()) for r in receipts)
        rows.append(
            {
                "receipts": len(receipts),
                "seal_ms": round(seal_ns / 1e6, 3),
                "verify_ms": round(verify_ns / 1e6, 3),
                "proof_ms": round(proof_ns / 1e6, 3),
                "proof_steps": len(proof["proof"]),
                "bytes_per_receipt": round(total_bytes / len(receipts)),
                "findings": len(findings),
            }
        )
    return rows


def anchor_latency(runs=5):
    from backend.app.core.config import settings
    from blockchain.anchoring import anchor_pending, fetch_anchors
    from blockchain.besu_client import BesuAnchorClient

    if not settings.ANCHOR_CONTRACT_ADDRESS:
        raise RuntimeError("ANCHOR_CONTRACT_ADDRESS is not set")
    client = BesuAnchorClient(
        settings.BESU_RPC_URL, settings.ANCHOR_PRIVATE_KEY, settings.ANCHOR_CONTRACT_ADDRESS
    )

    writes, reads = [], []
    for _ in range(runs):
        env = Env()
        parent = env.root_grant()
        env.call([parent])
        env.store.seal(env.wf)
        batches = env.store.get_batches(env.wf)

        start = time.perf_counter_ns()
        anchor_pending(client, env.wf, batches)
        writes.append(time.perf_counter_ns() - start)

        start = time.perf_counter_ns()
        fetch_anchors(client, env.wf)
        reads.append(time.perf_counter_ns() - start)

    return {"anchor_write": _stats_ms(writes), "anchor_read": _stats_ms(reads)}


def run_benchmarks(calls=300, postgres=False, chain=False):
    results = {
        "gateway_overhead": gateway_overhead(calls),
        "scaling": scaling(),
    }
    if postgres:
        try:
            results["postgres_gateway_overhead"] = gateway_overhead(min(calls, 100), "postgres")
        except Exception as exc:  # noqa: BLE001
            results["postgres_gateway_overhead"] = {"error": type(exc).__name__}
    if chain:
        try:
            results["anchor_latency"] = anchor_latency()
        except Exception as exc:  # noqa: BLE001
            results["anchor_latency"] = {"error": type(exc).__name__}
    return results