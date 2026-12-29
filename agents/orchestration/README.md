# Agent orchestration

[state.py](state.py) declares workflow state. [graph.py](graph.py) constructs
and compiles the LangGraph sequence:

`root_plan` -> `research_agent` -> `analysis_agent` -> `root_finalize`.

The graph is invoked by [../../backend/app/api/routes/agents.py](../../backend/app/api/routes/agents.py).
The provider selected for the request is carried in the graph state; it does
not change the global configured default.

[memory_guard.py](memory_guard.py) binds each research or analysis handoff to
the corresponding signed model outcome, records only its content hash, and
verifies that provenance and hash before the next agent consumes it. It also
blocks a small set of suspicious instruction patterns after Unicode
normalization and selected HTML, URL, Unicode-escape and Base64 decoding.
Input and encoded-token scan limits fail closed. Consuming prompts quote
handoffs as JSON and label them untrusted; this is a prompt boundary, not a
guarantee that a model will obey it. A blocked handoff
produces a `memory_guard_blocked` audit receipt and ends the workflow.
Version-1 handoffs name permitted consuming agents. Consumption is recorded
before the downstream model is invoked and checked by both verifiers.

These are checks on transient workflow state, not persistent memory or a
general semantic poisoning detector. Pattern matching can miss attacks and
can flag legitimate text, including discussion of prompt injection. The
provenance check does not establish that the signed content is factually
correct, and hashes may reveal predictable content by guessing.

[persistent_memory.py](persistent_memory.py) adds optional encrypted,
account-owned cross-workflow storage. Only explicitly selected entries reviewed
by a different admin account are eligible, and each consumer rechecks source
evidence, integrity, expiry and revocation. This is separate from transient
handoffs and does not turn approved content into trusted instructions. See the
[setup and retention boundary](../../README.md#persistent-memory-setup-and-use).
