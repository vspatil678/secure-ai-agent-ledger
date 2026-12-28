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
