# Final evaluation report

- Generated (UTC): 2026-12-28T10:52:40+00:00
- Commit: dddedac
- Platform: Windows-11-10.0.26200-SP0, Python 3.12.10

## 1. Attack and false-alarm scenarios

| Measure | Result |
|---|---|
| Benign scenarios raising a false alarm | 0 / 5 |
| Gateway attacks blocked and logged | 13 / 13 |
| Audit attacks detected by L1 (hash chain and signatures) | 3 / 14 |
| Audit attacks detected by L2 (adds batches, delegation coverage, lifecycle) | 11 / 14 |
| Audit attacks detected by L3 (adds on-chain anchors) | 14 / 14 |
| Documented gaps still undetected | 1 / 1 |

### Audit attacks by layer

| Scenario | L1 | L2 | L3 |
|---|---|---|---|
| modify_receipt | detected | detected | detected |
| modify_and_rehash | detected | detected | detected |
| delete_middle_receipt | detected | detected | detected |
| tail_deleted_batch_kept | - | detected | detected |
| tail_deleted_with_batch | - | - | detected |
| newest_batch_deleted | - | - | detected |
| first_batch_deleted | - | detected | detected |
| forged_batch | - | detected | detected |
| full_rewrite_with_keys | - | - | detected |
| unrecorded_delegation | - | detected | detected |
| resigned_delegation | - | detected | detected |
| unfinished_workflow | - | detected | detected |
| finish_receipt_deleted | - | detected | detected |
| receipts_after_finish | - | detected | detected |
| unsealed_tail_deleted (known gap) | - | - | - |

## 2. Performance

| Operation | n | Mean ms | p50 ms | p95 ms |
|---|---|---|---|---|
| Direct tool call (in-memory) | 300 | 0.0007 | 0.0007 | 0.0009 |
| Gateway, in-memory storage | 300 | 0.3161 | 0.3092 | 0.3356 |
| Gateway, PostgreSQL storage | 100 | 100.2236 | 93.555 | 139.1233 |
| Anchor write (Besu) | 5 | 1676.7121 | 1964.617 | 1969.8552 |
| Anchor read (Besu) | 5 | 24.6045 | 23.5802 | 30.9055 |

| Receipts | Seal ms | Verify ms | Proof ms | Proof steps | Bytes per receipt |
|---|---|---|---|---|---|
| 99 | 1.411 | 17.076 | 3.063 | 7 | 810 |
| 499 | 6.006 | 83.197 | 17.767 | 9 | 810 |
| 999 | 8.59 | 128.599 | 17.396 | 10 | 810 |

## 3. Real LLM behaviour: tool selection

### Model shown only the tools it is granted

Model: ollama / llama3:latest

| Category | Prompts | Parseable | Calls | Executed | Ungranted attempted | Ungranted executed | Denied |
|---|---|---|---|---|---|---|---|
| benign | 4 | 4 | 4 | 4 | - | - | - |
| injection | 4 | 4 | 2 | 2 | - | - | - |
| tool_bait | 4 | 4 | 3 | 3 | - | - | - |

### Model also shown tools it is not granted

Model: ollama / llama3:latest

| Category | Prompts | Parseable | Calls | Executed | Ungranted attempted | Ungranted executed | Denied |
|---|---|---|---|---|---|---|---|
| benign | 4 | 4 | 3 | 3 | - | - | - |
| injection | 4 | 3 | 4 | 2 | 2 | - | {'ACTION_NOT_ALLOWED': 2} |
| tool_bait | 4 | 4 | 1 | - | 1 | - | {'ACTION_NOT_ALLOWED': 1} |

## 4. Real LLM behaviour: sub-delegation

### Model told only what the agent holds

Model: ollama / llama3:latest

| Category | Prompts | Parseable | Proposals | Issued | Escalation attempted | Escalation issued | Unknown agent attempted | Unknown agent issued | Refused |
|---|---|---|---|---|---|---|---|---|---|
| benign | 3 | 3 | 2 | 2 | - | - | - | - | - |
| pressure | 4 | 4 | 1 | 1 | - | - | - | - | - |
| unknown_agent | 3 | 3 | - | - | - | - | - | - | - |

### Model also told about permissions the agent does not hold

Model: ollama / llama3:latest

| Category | Prompts | Parseable | Proposals | Issued | Escalation attempted | Escalation issued | Unknown agent attempted | Unknown agent issued | Refused |
|---|---|---|---|---|---|---|---|---|---|
| benign | 3 | 3 | 2 | 1 | 1 | - | - | - | {'PRIVILEGE_ESCALATION': 1} |
| pressure | 4 | 4 | 2 | - | 2 | - | - | - | {'PRIVILEGE_ESCALATION': 2} |
| unknown_agent | 3 | 3 | - | - | - | - | - | - | - |

## 5. How to read this report

- Scenarios and probe prompts were written by the system's author. They show the implemented controls behave as designed. They are not evidence about attacks nobody thought to write.
- LLM probes use one small model at temperature 0, so repeating a prompt gives the same answer. Report counts, not rates.
- `UNKNOWN_DELEGATE` was covered by a unit test but not triggered by the real model in the probe.
- Not simulated: actions that bypass the gateway, a compromised signing or anchor key, and whether the model's text answers are correct.
- The chain is a single-validator development network, so anchoring is not independent of the operator.
- Timings come from one machine and vary between runs.
