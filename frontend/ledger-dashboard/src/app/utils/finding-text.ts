const TEXT: Record<string, string> = {
  SEQUENCE_GAP: 'A receipt is missing: sequence numbers are not continuous.',
  UNTRUSTED_SIGNER: 'A receipt was signed by an identity that is not the audit signer.',
  HASH_MISMATCH: 'A receipt no longer matches its own hash, so it was changed after it was written.',
  SIGNATURE_INVALID: 'A receipt signature does not verify.',
  CHAIN_BROKEN: 'A receipt does not link to the hash of the one before it.',
  INTENT_WITHOUT_OUTCOME: 'A tool request was recorded with no outcome, so a receipt is missing or the run crashed.',
  DUPLICATE_DELEGATION_ISSUANCE: 'The same delegation was recorded as issued more than once.',
  DELEGATION_REFERENCE_MISSING: 'An executed action does not reference the delegation it relied on.',
  UNRECORDED_DELEGATION: 'An action ran under a delegation that has no issuance receipt.',
  DELEGATION_HASH_MISMATCH: 'The delegation used differs from the one recorded when it was issued.',
  BATCH_SIGNATURE_INVALID: 'A sealed batch has an invalid signature.',
  SEALED_RECEIPTS_MISSING: 'Receipts covered by a sealed batch are no longer present.',
  MERKLE_ROOT_MISMATCH: 'The receipts no longer reproduce the sealed batch root.',
  BATCH_HEAD_MISMATCH: 'The last receipt of a batch differs from what was sealed.',
  BATCH_SEQUENCE_GAP: 'A sealed batch is missing from the batch list.',
  BATCH_CHAIN_BROKEN: 'A batch does not link to the root of the previous batch.',
  BATCH_RANGE_GAP: 'Batches do not cover a continuous range of receipts.',
  ANCHORED_BATCH_MISSING_LOCALLY: 'A batch committed on-chain is missing from local storage.',
  LOCAL_BATCH_DIFFERS_FROM_ANCHOR: 'A local batch differs from the commitment stored on-chain.',
  ANCHORED_RECEIPTS_MISSING: 'Receipts committed on-chain are no longer present locally.',
  ANCHORED_ROOT_MISMATCH: 'The local receipts do not reproduce the root stored on-chain.',
  ANCHOR_CHECK_UNAVAILABLE: 'The chain could not be reached, so the on-chain check did not run.',
  WORKFLOW_UNFINISHED: 'The workflow started but never recorded a finish, so it crashed, was stopped, or its final receipt was removed.',
  DUPLICATE_WORKFLOW_START: 'The workflow recorded more than one start.',
  DUPLICATE_WORKFLOW_FINISH: 'The workflow recorded more than one finish.',
  RECEIPTS_AFTER_FINISH: 'Receipts were written after the workflow recorded its finish.',
  START_TIMESTAMP_INVALID: 'The workflow start has an unreadable timestamp, so its age cannot be checked.',
};

export function explainFinding(code: string): string {
  return TEXT[code] ?? 'Unrecognised finding.';
}
