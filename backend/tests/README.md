# Backend tests

From the repository root:

```powershell
python -m pytest backend\tests -v
```

[../../conftest.py](../../conftest.py) configures in-memory defaults, while
[conftest.py](conftest.py) provides an authenticated test client. Test files
cover API/authentication, agent selection and delegation, gateway checks,
audit and lifecycle, storage, and anchoring.

## Finding a test

| Area | Files |
| --- | --- |
| API, login, and roles | `test_api.py`, `test_auth.py`, `test_auth_audit.py`, `test_admin.py`, `test_cors.py`, `test_dashboard_api.py` |
| Agents and delegation | `test_delegation.py`, `test_delegation_selection.py`, `test_tool_selection.py`, `test_chain.py`, `test_issuance_audit.py`, `test_signing.py` |
| Gateway and storage | `test_gateway.py`, `test_hardening.py`, `test_storage_layer.py`, `test_persistence.py` |
| Audit and lifecycle | `test_audit.py`, `test_initiator_audit.py`, `test_lifecycle.py`, `test_batches.py`, `test_merkle.py`, `test_sweep.py` |
| Anchoring and evaluation | `test_anchoring.py`, `test_besu_chain.py`, `test_evaluation.py` |

`test_gateway.py` includes deterministic authorization cases using explicit
tool requests and an in-process observer double. Unknown tools return
`UNKNOWN_TOOL` only after authorization; an ungranted tool returns
`ACTION_NOT_ALLOWED`. Text mentioning a tool is not itself a tool call.

`RUN_DB_TESTS=1` and `RUN_CHAIN_TESTS=1` opt in to external PostgreSQL and
Besu tests respectively. Those tests can append persistent records or deploy
contracts; use dedicated test services and do not enable them on shared
services without approval.

`test_evidence_profile.py`, `test_gap_integration.py`,
`test_memory_guard.py`, and `test_persistent_memory.py` cover the hardened
monitored path and account-owned memory. `test_agent_memory_postgres.py` uses
only `LEDGER_ISOLATED_TEST_DSN`, an explicit isolated database, and creates/drops
unique test schemas. Run `python -m evaluation.gaps` for grouped gap-control
acceptance results; skipped database coverage is reported as incomplete.
