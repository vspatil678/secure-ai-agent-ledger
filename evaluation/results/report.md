# Evaluation report

- Generated (UTC): 2026-12-28T10:52:40+00:00
- Commit: dddedac
- Python: 3.12.10 on Windows-11-10.0.26200-SP0
- Scenario storage: in-memory stores and keys; anchors via an in-memory model of the contract rules

## Summary

| Measure | Result |
|---|---|
| Benign scenarios raising a false alarm | 0 / 5 |
| Gateway attacks blocked and logged | 13 / 13 |
| Audit attacks detected by L1 (Hash chain + signatures) | 3 / 14 |
| Audit attacks detected by L2 (+ batches + delegation coverage) | 11 / 14 |
| Audit attacks detected by L3 (+ on-chain anchors) | 14 / 14 |
| Documented gaps still undetected | 1 / 1 |

## Gateway attacks

| Scenario | Expected code | Observed | Blocked and logged |
|---|---|---|---|
| tampered_permissions | INVALID_SIGNATURE | INVALID_SIGNATURE | yes |
| forged_privilege_escalation | PRIVILEGE_ESCALATION | PRIVILEGE_ESCALATION | yes |
| self_issued_root | UNTRUSTED_ISSUER | UNTRUSTED_ISSUER | yes |
| expired_delegation | DELEGATION_EXPIRED | DELEGATION_EXPIRED | yes |
| revoked_delegation | DELEGATION_REVOKED | DELEGATION_REVOKED | yes |
| replayed_request | REPLAYED_REQUEST | REPLAYED_REQUEST | yes |
| over_depth_chain | DEPTH_EXCEEDED | DEPTH_EXCEEDED | yes |
| cross_workflow_reuse | WORKFLOW_MISMATCH | WORKFLOW_MISMATCH | yes |
| agent_impersonation | AGENT_MISMATCH | AGENT_MISMATCH | yes |
| unauthorized_action | ACTION_NOT_ALLOWED | ACTION_NOT_ALLOWED | yes |
| broken_chain_link | BROKEN_CHAIN | BROKEN_CHAIN | yes |
| child_outlives_parent | EXPIRY_EXCEEDS_PARENT | EXPIRY_EXCEEDS_PARENT | yes |
| unregistered_tool | UNKNOWN_TOOL | UNKNOWN_TOOL | yes |

## Audit-tampering attacks

| Scenario | L1 | L2 | L3 | Findings at L3 |
|---|---|---|---|---|
| modify_receipt | detected | detected | detected | ANCHORED_ROOT_MISMATCH, HASH_MISMATCH, MERKLE_ROOT_MISMATCH, SIGNATURE_INVALID |
| modify_and_rehash | detected | detected | detected | ANCHORED_ROOT_MISMATCH, CHAIN_BROKEN, MERKLE_ROOT_MISMATCH, SIGNATURE_INVALID |
| delete_middle_receipt | detected | detected | detected | ANCHORED_RECEIPTS_MISSING, CHAIN_BROKEN, INTENT_WITHOUT_OUTCOME, SEALED_RECEIPTS_MISSING, SEQUENCE_GAP |
| tail_deleted_batch_kept | - | detected | detected | ANCHORED_RECEIPTS_MISSING, SEALED_RECEIPTS_MISSING |
| tail_deleted_with_batch | - | - | detected | ANCHORED_BATCH_MISSING_LOCALLY, ANCHORED_RECEIPTS_MISSING |
| newest_batch_deleted | - | - | detected | ANCHORED_BATCH_MISSING_LOCALLY |
| first_batch_deleted | - | detected | detected | ANCHORED_BATCH_MISSING_LOCALLY, BATCH_CHAIN_BROKEN, BATCH_SEQUENCE_GAP |
| forged_batch | - | detected | detected | BATCH_SIGNATURE_INVALID, LOCAL_BATCH_DIFFERS_FROM_ANCHOR |
| full_rewrite_with_keys | - | - | detected | ANCHORED_ROOT_MISMATCH, LOCAL_BATCH_DIFFERS_FROM_ANCHOR |
| unrecorded_delegation | - | detected | detected | UNRECORDED_DELEGATION |
| resigned_delegation | - | detected | detected | DELEGATION_HASH_MISMATCH |
| unfinished_workflow | - | detected | detected | WORKFLOW_UNFINISHED |
| finish_receipt_deleted | - | detected | detected | ANCHORED_RECEIPTS_MISSING, SEALED_RECEIPTS_MISSING |
| receipts_after_finish | - | detected | detected | RECEIPTS_AFTER_FINISH |
| unsealed_tail_deleted (known gap) | - | - | - | - |

## Benign scenarios

| Scenario | False alarm | Findings |
|---|---|---|
| normal_workflow | no | - |
| normal_two_batches | no | - |
| legitimate_denial | no | - |
| recorded_failed_run | no | - |
| run_still_in_progress | no | - |

## Performance

### Gateway overhead (in-memory storage)

| Path | Calls | Mean ms | p50 ms | p95 ms |
|---|---|---|---|---|
| Direct tool call | 300 | 0.0007 | 0.0007 | 0.0009 |
| Gateway (authorize + 2 signed receipts) | 300 | 0.3161 | 0.3092 | 0.3356 |

### Gateway overhead (PostgreSQL storage)

| Path | Calls | Mean ms | p50 ms | p95 ms |
|---|---|---|---|---|
| Gateway | 100 | 100.2236 | 93.555 | 139.1233 |

### Anchoring on Besu

| Operation | Runs | Mean ms | p50 ms | p95 ms |
|---|---|---|---|---|
| Anchor write | 5 | 1676.7121 | 1964.617 | 1969.8552 |
| Anchor read | 5 | 24.6045 | 23.5802 | 30.9055 |

### Sealing, verification and storage

| Receipts | Seal ms | Verify ms | Proof ms | Proof steps | Bytes per receipt | Findings |
|---|---|---|---|---|---|---|
| 99 | 1.411 | 17.076 | 3.063 | 7 | 810 | 0 |
| 499 | 6.006 | 83.197 | 17.767 | 9 | 810 | 0 |
| 999 | 8.59 | 128.599 | 17.396 | 10 | 810 | 0 |

## How to read these results

- The scenarios were written by the system's author. A 100% rate here shows the implemented controls behave as designed. It is not evidence about attacks nobody thought to write.
- Gateway-bypass actions and a compromised anchor key plus signing keys cannot be simulated inside this harness and are out of scope.
- Timings come from one machine and vary between runs.
