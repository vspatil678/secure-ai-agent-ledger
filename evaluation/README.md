# Evaluation

This package contains a scenario/benchmark harness and separate model probes.
Results are examples from particular runs, not guarantees of correctness or
security.
The current scenarios test unrecorded and changed delegations as gateway
rejections. Older saved reports describe behavior at their recorded commit
and should not be treated as results for the current code.

## File sequence

1. [run.py](run.py) calls [scenarios.py](scenarios.py), [world.py](world.py),
   and [bench.py](bench.py), then [report.py](report.py) renders output.
2. [llm_probe.py](llm_probe.py) and
   [delegation_probe.py](delegation_probe.py) exercise a configured real LLM.
3. [final_report.py](final_report.py) combines available result files.
4. [results/](results/README.md) contains saved outputs.

Run commands from the repository root, for example
`python -m evaluation.run --help`. The runners can overwrite result files.
Optional PostgreSQL or chain measurements can write to external services;
model probes send prompts to the configured provider. Use isolated services,
an alternate output directory where supported, and authorization before running.

## Combined gap-control acceptance evaluation

The runner currently references `backend/tests/test_memory_guard.py` and
`backend/tests/test_persistent_memory.py`, which are absent from this checkout.
The command therefore fails until those suites are restored or the runner is
updated. Do not treat historical grouped results as current coverage.

```powershell
python -m evaluation.gaps
```

When its selected suites are available, this runs them in one pytest process
and prints JSON with per-gap test counts and `passed`, `failed`, `incomplete`,
or `not_run` results. The integration tests exercise observer, checkpoint, and
verifier code using model and anchor test doubles; they do not establish an
end-to-end persistent-memory workflow. Groups overlap.

The selected PostgreSQL persistence/schema/decision tests are skipped
unless `LEDGER_ISOLATED_TEST_DSN` explicitly names an isolated test database.
The evaluator exits nonzero when any group is incomplete, including skips.
Provision an isolated PostgreSQL instance and supply its DSN through protected
process configuration for a complete run. The tests create and drop uniquely
named schemas in that database; do not point them at a shared/production
database. They do not use `DATABASE_URL` for these checks.

Use `--output <path>` to retain the JSON result. The output states its
limitations explicitly and does not relabel broad research gaps as universally
closed.
