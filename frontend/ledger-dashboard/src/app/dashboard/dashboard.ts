import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { forkJoin } from 'rxjs';

import { LedgerApi, LlmProvider, describeError } from '../services/ledger-api';
import { Batch, Finding, ProofResponse, Receipt, RevokeReason, RunResult, VerifyReport } from '../models/models';
import { delegationRows } from '../utils/delegation-tree';
import { explainFinding } from '../utils/finding-text';
import { TamperKind, tamper } from '../utils/tamper';
import { AuthService } from '../auth/auth.service';
import { MemoryPanel } from '../memory/memory-panel';

const RECENT_KEY = 'ledger.recentWorkflows';
const RECENT_MAX = 8;

interface TamperView {
  description: string;
  report: VerifyReport;
}

function workflowFailure(err: unknown): { workflowId: string; message: string } | null {
  if (!(err instanceof HttpErrorResponse)) {
    return null;
  }
  const body: unknown = err.error;
  if (!body || typeof body !== 'object' || !('detail' in body)) {
    return null;
  }
  const detail = body.detail;
  if (
    !detail || typeof detail !== 'object' || !('code' in detail) ||
    typeof detail.code !== 'string' ||
    !['MEMORY_GUARD_BLOCKED', 'VERIFICATION_FAILED', 'VERIFICATION_UNAVAILABLE'].includes(detail.code) ||
    !('workflow_id' in detail) ||
    typeof detail.workflow_id !== 'string' || !('message' in detail) ||
    typeof detail.message !== 'string'
  ) {
    return null;
  }
  return { workflowId: detail.workflow_id, message: detail.message };
}

function loadRecent(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === 'string').slice(0, RECENT_MAX)
      : [];
  } catch {
    return [];
  }
}

@Component({
  selector: 'app-dashboard',
  imports: [MemoryPanel],
  templateUrl: './dashboard.html',
  styleUrl: './dashboard.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class Dashboard {
  protected readonly auth = inject(AuthService);
  private readonly api = inject(LedgerApi);
  private openToken = 0;

  protected readonly prompt = signal('Explain why blockchain is useful for AI agent audit logging.');
  protected readonly llmProvider = signal<LlmProvider | null>(null);
  protected readonly running = signal(false);
  protected readonly lastRun = signal<RunResult | null>(null);
  protected readonly memoryIds = signal<string[]>([]);
  protected readonly rememberOutputs = signal(false);

  protected readonly workflowInput = signal('');
  protected readonly loading = signal(false);
  protected readonly error = signal('');
  protected readonly recent = signal<string[]>(loadRecent());

  protected readonly activeId = signal<string | null>(null);
  protected readonly receipts = signal<Receipt[]>([]);
  protected readonly batches = signal<Batch[]>([]);
  protected readonly report = signal<VerifyReport | null>(null);
  protected readonly delegations = computed(() => delegationRows(this.receipts()));
  protected readonly revokeReasons: { value: RevokeReason; label: string }[] = [
    { value: 'policy_violation', label: 'Policy violation' },
    { value: 'key_compromise', label: 'Key compromise' },
    { value: 'task_cancelled', label: 'Task cancelled' },
    { value: 'other', label: 'Other' },
  ];
  protected readonly revokeTarget = signal<string | null>(null);
  protected readonly revokeReason = signal<RevokeReason>('policy_violation');
  protected readonly revokeBusy = signal(false);
  protected readonly revokeNote = signal('');
  protected readonly revokedIds = computed(
    () => new Set(
      this.receipts()
        .filter((r) => r.event_type === 'delegation_revoked')
        .map((r) => r.delegation_id)
        .filter((id): id is string => typeof id === 'string' && id.length > 0),
    ),
  );

  protected readonly proof = signal<ProofResponse | null>(null);
  protected readonly proofError = signal('');

  protected readonly tamperView = signal<TamperView | null>(null);
  protected readonly tamperNote = signal('');
  protected readonly tamperBusy = signal(false);

  protected readonly layers = [
    { key: 'L1', label: 'Hash chain and signatures' },
    { key: 'L2', label: 'Plus batches and delegation coverage' },
    { key: 'L3', label: 'Plus on-chain anchors' },
  ] as const;

  protected onPrompt(event: Event): void {
    this.prompt.set((event.target as HTMLTextAreaElement).value);
  }

  protected onLlmProvider(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    if (value === 'ollama' || value === 'gemini' || value === '') {
      this.llmProvider.set(value || null);
    }
  }

  protected onWorkflowInput(event: Event): void {
    this.workflowInput.set((event.target as HTMLInputElement).value);
  }

  protected onOpenSubmit(event: Event): void {
    event.preventDefault();
    this.open(this.workflowInput());
  }

  protected run(): void {
    if (!this.auth.canOperate()) {
      return;
    }
    const text = this.prompt().trim();
    if (!text || this.running()) {
      return;
    }
    this.running.set(true);
    this.error.set('');
    this.api.runTask(text, this.llmProvider(), this.memoryIds(), this.rememberOutputs()).subscribe({
      next: (result) => {
        this.lastRun.set(result);
        this.running.set(false);
        this.open(result.workflow_id);
      },
      error: (err: unknown) => {
        this.running.set(false);
        const blocked = workflowFailure(err);
        if (blocked) {
          this.open(blocked.workflowId, blocked.message);
        }
        this.error.set(blocked?.message ?? describeError(err));
      },
    });
  }

  protected open(id: string, failureContext?: string): void {
    const workflowId = id.trim();
    if (!workflowId) {
      return;
    }
    this.revokeTarget.set(null);
    if (workflowId !== this.activeId()) {
      this.revokeNote.set('');
    }
    const token = ++this.openToken;
    this.loading.set(true);
    this.error.set('');
    this.proof.set(null);
    this.proofError.set('');
    this.tamperView.set(null);
    this.tamperNote.set('');

    forkJoin({
      receipts: this.api.receipts(workflowId),
      report: this.api.verify(workflowId),
      batches: this.api.batches(workflowId),
    }).subscribe({
      next: ({ receipts, report, batches }) => {
        if (token !== this.openToken) {
          return;
        }
        this.activeId.set(workflowId);
        this.workflowInput.set(workflowId);
        this.receipts.set(receipts.receipts);
        this.report.set(report);
        this.batches.set(batches.batches);
        this.remember(workflowId);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        if (token !== this.openToken) {
          return;
        }
        this.loading.set(false);
        const message = describeError(err);
        this.error.set(failureContext ? `${failureContext} ${message}` : message);
      },
    });
  }

  protected askRevoke(delegationId: string): void {
    if (!this.auth.isAdmin() || this.loading() || this.revokeBusy()) {
      return;
    }
    this.revokeNote.set('');
    this.revokeReason.set('policy_violation');
    this.revokeTarget.set(delegationId);
  }

  protected cancelRevoke(): void {
    this.revokeTarget.set(null);
  }

  protected onReason(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    const reason = this.revokeReasons.find((item) => item.value === value);
    if (reason) {
      this.revokeReason.set(reason.value);
    }
  }

  protected confirmRevoke(): void {
    const delegationId = this.revokeTarget();
    const workflowId = this.activeId();
    if (
      !this.auth.isAdmin() || !delegationId || !workflowId || this.loading() ||
      this.revokeBusy() || this.revokedIds().has(delegationId)
    ) {
      return;
    }
    const token = this.openToken;
    this.revokeBusy.set(true);
    this.revokeNote.set('');
    this.api.revokeDelegation(delegationId, workflowId, this.revokeReason()).subscribe({
      next: (result) => {
        this.revokeBusy.set(false);
        this.revokeTarget.set(null);
        this.revokeNote.set(
          `Revoked delegation ${delegationId} in workflow ${workflowId}. ` +
          `Recorded as receipt #${result.receipt_sequence_no} (anchoring: ${result.anchor_status}).`,
        );
        if (token === this.openToken && workflowId === this.activeId()) {
          this.open(workflowId);
        }
      },
      error: (err: unknown) => {
        this.revokeBusy.set(false);
        this.revokeNote.set(`Workflow ${workflowId}: ${describeError(err)}`);
      },
    });
  }

  protected showProof(sequenceNo: number): void {
    const id = this.activeId();
    if (!id) {
      return;
    }
    const token = this.openToken;
    this.proof.set(null);
    this.proofError.set('');
    this.api.proof(id, sequenceNo).subscribe({
      next: (proof) => {
        if (token === this.openToken) {
          this.proof.set(proof);
        }
      },
      error: (err: unknown) => {
        if (token === this.openToken) {
          this.proofError.set(describeError(err));
        }
      },
    });
  }

  protected simulate(kind: TamperKind): void {
    const id = this.activeId();
    if (!id || this.tamperBusy()) {
      return;
    }
    const result = tamper(this.receipts(), kind);
    if (!result) {
      this.tamperView.set(null);
      this.tamperNote.set('Not enough receipts to simulate this attack.');
      return;
    }
    const token = this.openToken;
    this.tamperBusy.set(true);
    this.tamperNote.set('');
    this.api.verifyBundle(id, result.receipts).subscribe({
      next: (report) => {
        if (token === this.openToken) {
          this.tamperView.set({ description: result.description, report });
        }
        this.tamperBusy.set(false);
      },
      error: (err: unknown) => {
        if (token === this.openToken) {
          this.tamperNote.set(describeError(err));
        }
        this.tamperBusy.set(false);
      },
    });
  }

  protected short(value: string | undefined, length = 10): string {
    return value ? `${value.slice(0, length)}…` : '';
  }

  protected explain(code: string): string {
    return explainFinding(code);
  }

  protected where(finding: Finding): string {
    if (typeof finding.sequence_no === 'number') {
      return `receipt #${finding.sequence_no}`;
    }
    if (typeof finding.batch_no === 'number') {
      return `batch ${finding.batch_no}`;
    }
    return '';
  }

  protected detail(r: Receipt): string {
    switch (r.event_type) {
      case 'delegation_issued':
        return `grants ${(r.allowed_actions ?? []).join(', ') || 'nothing'} to ${r.agent_id ?? '?'}`;
      case 'intent':
        return `${r.agent_id ?? '?'} requests ${r.action ?? '?'}`;
      case 'outcome':
        return `${r.status ?? '?'}${r.reason_code && r.reason_code !== 'OK' ? ` (${r.reason_code})` : ''}`;
      case 'authorization_granted':
        return `authorized ${r.agent_id ?? '?'} to request ${r.action ?? '?'}`;
      case 'delegation_revoked':
        return `revoked by ${r.revoked_by ?? '?'} (${r.reason ?? '?'})`;
      case 'workflow_started':
        return `started by ${r.initiated_by ?? '?'} (${r.initiator_role ?? '?'})`;
      case 'login_succeeded':
        return `${r.username ?? '?'} signed in (${r.role ?? '?'})`;
      case 'login_lockout':
        return `${r.username ?? '?'} locked out after repeated failed sign-ins`;
      case 'tool_selection':
        return `${r.agent_id ?? '?'} proposed ${r.proposed_count ?? 0} tool call(s) (${r.selection_status ?? '?'})`;
      case 'delegation_selection':
        return `${r.agent_id ?? '?'} proposed ${r.proposed_count ?? 0} delegation(s) (${r.selection_status ?? '?'})`;
      case 'delegation_refused':
        return `${r.issuer_id ?? '?'} was refused delegating to ${r.target_agent ?? '?'}: ${r.reason_code ?? '?'}`;
      case 'workflow_finished':
        return `finished: ${r.status ?? '?'}${r.error_type ? ` (${r.error_type})` : ''}`;
      case 'memory_handoff':
        return `protected handoff from ${r.agent_id ?? '?'}`;
      case 'memory_guard_blocked':
        return `blocked ${r.agent_id ?? '?'} handoff: ${r.reason_code ?? '?'}`;
      default:
        return '';
    }
  }

  protected anchorState(batch: Batch, rep: VerifyReport): 'anchored' | 'pending' | 'unknown' {
    if (rep.anchor_status === 'unavailable') {
      return 'unknown';
    }
    return rep.anchor_status === 'checked' && batch.batch_no <= rep.anchored_batches
      ? 'anchored'
      : 'pending';
  }

  private remember(id: string): void {
    const next = [id, ...this.recent().filter((x) => x !== id)].slice(0, RECENT_MAX);
    this.recent.set(next);
    try {
      localStorage.setItem(RECENT_KEY, JSON.stringify(next));
    } catch {
      // Storage unavailable: the list just won't persist.
    }
  }

  protected readonly initiator = computed(
    () => this.receipts().find((r) => r.event_type === 'workflow_started')?.initiated_by ?? null,
  );
  protected readonly isSystemChain = computed(() => (this.activeId() ?? '').startsWith('system-'));
}
