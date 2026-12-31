# Architecture documentation

## Services and execution

- The Angular dashboard calls a FastAPI backend. Login uses account roles
  (`viewer`, `operator`, and `admin`) and short-lived bearer tokens.
- The backend runs a fixed LangGraph workflow: root planning, research,
  analysis, and root finalization. A gateway checks delegated authority and
  sends mediated model and registered tool calls to the separate observer.
- The observer executes calls and keeps signed evidence in its own SQLite
  store. The backend records signed receipts, seals Merkle batches, and can
  anchor commitments to a local Besu chain.
- A separate public-key-only verifier checks configured evidence. Checkpoint
  witnessing and complete-evidence gating are optional configuration profiles.

See the [execution flow](../../../README.md#execution-flow),
[observer guide](../../../observation/README.md), and
[verifier guide](../../../verification/README.md) for details and limitations.
Separate local processes do not imply independent administration or network
confinement; the included single-validator chain is for development.

## Storage and memory

PostgreSQL can persist users, audit records, and other application state.
`STORAGE_BACKEND=memory` instead uses ephemeral in-process storage. Its user
store starts empty and is not populated by the PostgreSQL user CLI.

Persistent **agent** memory is a separate, incomplete integration. Its
[service](../../../agents/orchestration/persistent_memory.py), storage, and
verification components exist, but the
[task request](../../../backend/app/models/agent.py) has no memory-selection
or save fields. There are no memory-management API routes or dashboard
controls. Do not expect `MEMORY_ENABLED=true` to enable an end-to-end memory
workflow.

The `ledger-viewer`, `ledger-operator`, and `ledger-admin` users are created
only by an isolated [authentication test fixture](../../../backend/tests/test_auth.py).
They are not application defaults and do not provide real login accounts.

## Setup and validation

Follow the [developer installation guide](../../../README.md#installation-windows-and-powershell)
and the [workspace task guide](../../../.vscode/README.md). Create actual
PostgreSQL accounts with the user-management command; do not use test fixtures
as deployed credentials.

The grouped evaluation runner currently references absent
`test_memory_guard.py` and `test_persistent_memory.py` modules. Historical
passing counts therefore do not establish the current checkout's coverage.
The [documentation index](../../README.md) links to the refreshed Word
document, presentation, and diagrams. Their dated test snapshot does not
certify a running deployment; Figure 2 in the Word document is historical.
