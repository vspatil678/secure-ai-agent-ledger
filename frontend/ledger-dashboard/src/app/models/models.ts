export interface Receipt {
  event_id: string;
  workflow_id: string;
  sequence_no: number;
  event_type: string;
  timestamp_utc: string;
  previous_hash: string;
  event_hash: string;
  signer_id: string;
  signature: string;
  agent_id?: string;
  action?: string;
  status?: string;
  reason_code?: string;
  issuer_id?: string;
  delegation_id?: string;
  revoked_by?: string;
  reason?: string;
  parent_delegation_id?: string;
  allowed_actions?: string[];
  expires_at_utc?: string;
  [key: string]: unknown;
  initiated_by?: string;
  initiator_role?: string;
  username?: string;
  role?: string;
  selection_status?: string;
  proposed_count?: number;
  target_agent?: string
  error_type?: string;
}

export interface Batch {
  batch_id: string;
  workflow_id: string;
  batch_no: number;
  first_seq: number;
  last_seq: number;
  leaf_count: number;
  merkle_root: string;
  last_event_hash: string;
  previous_batch_root: string;
  created_utc: string;
}

export interface Finding {
  code: string;
  sequence_no?: number;
  batch_no?: number;
  delegation_id?: string;
  [key: string]: unknown;
}

export interface LayerFindings {
  L1: string[];
  L2: string[];
  L3: string[];
}

export interface VerifyReport {
  workflow_id: string;
  receipt_count: number;
  batch_count: number;
  sealed_through_seq: number;
  unsealed_receipts: number;
  anchor_status: 'disabled' | 'checked' | 'unavailable';
  independent_verification?: 'checked' | 'not_checked';
  independent_authority?: 'checked' | 'partial' | 'not_checked' | 'not_applicable';
  independent_checkpoint_status?: 'checked' | 'partial' | 'not_checked' | 'not_applicable';
  independent_checkpoint_count?: number | null;
  independent_anchor_status?: 'checked' | 'not_checked';
  independent_anchored_batches?: number | null;
  independent_observed_operations?: number | null;
  anchored_batches: number;
  anchored_through_seq: number;
  unanchored_batches: number[];
  valid: boolean;
  coverage_complete?: boolean;
  findings: Finding[];
  layers: LayerFindings;
  lifecycle?: { state: 'not_tracked' | 'in_progress' | 'finished' | 'unfinished'; status: string };
}

export interface ProofStep {
  side: 'L' | 'R';
  hash: string;
}

export interface ProofResponse {
  batch: Batch;
  receipt: Receipt;
  proof: ProofStep[];
  verified: boolean;
}

export interface RunResult {
  workflow_id: string;
  execution_status: string;
  response: string;
  anchor_status: string;
  anchor_tx_hashes: string[];
  memory_candidates?: string[];
}

export interface AgentMemory {
  memory_id: string;
  owner: string;
  workflow_id: string;
  field: 'research_output' | 'analysis_output';
  content: string;
  created_at: string;
  expires_at: string;
  status: 'pending' | 'approved' | 'revoked' | 'expired';
  approved_by: string | null;
}

export type RevokeReason = 'key_compromise' | 'task_cancelled' | 'policy_violation' | 'other';

export interface RevokeResult {
  delegation_id: string;
  workflow_id: string;
  revoked_by: string;
  receipt_sequence_no: number;
  anchor_status: string;
}
