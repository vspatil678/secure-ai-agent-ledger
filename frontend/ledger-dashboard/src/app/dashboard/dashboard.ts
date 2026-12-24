import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { forkJoin } from 'rxjs';

import { LedgerApi, describeError } from '../services/ledger-api';
import { Batch, Finding, ProofResponse, Receipt, RunResult, VerifyReport } from '../models/models';
import { delegationRows } from '../utils/delegation-tree';
import { explainFinding } from '../utils/finding-text';
import { TamperKind, tamper } from '../utils/tamper';

const RECENT_KEY = 'ledger.recentWorkflows';
const RECENT_MAX = 8;

interface TamperView {
  description: string;
  report: VerifyReport;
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
  selector: 'app-root',
  templateUrl: './dashboard.html',
  styleUrl: './dashboard.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {
  private readonly api = inject(LedgerApi);
  private openToken = 0;

  protected readonly prompt = signal('Explain why blockchain is useful for AI agent audit logging.');
  protected readonly running = signal(false);
  protected readonly lastRun = signal<RunResult | null>(null);

  protected readonly workflowInput = signal('');
  protected readonly loading = signal(false);
  protected readonly error = signal('');
  protected readonly recent = signal<string[]>(loadRecent());

  protected readonly activeId = signal<string | null>(null);
  protected readonly receipts = signal<Receipt[]>([]);
  protected readonly batches = signal<Batch[]>([]);
  protected readonly report = signal<VerifyReport | null>(null);
  protected readonly delegations = computed(() => delegationRows(this.receipts()));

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

  protected onWorkflowInput(event: Event): void {
    this.workflowInput.set((event.target as HTMLInputElement).value);
  }

  protected onOpenSubmit(event: Event): void {
    event.preventDefault();
    this.open(this.workflowInput());
  }

  protected run(): void {
    const text = this.prompt().trim();
    if (!text || this.running()) {
      return;
    }
    this.running.set(true);
    this.error.set('');
    this.api.runTask(text).subscribe({
      next: (result) => {
        this.lastRun.set(result);
        this.running.set(false);
        this.open(result.workflow_id);
      },
      error: (err: unknown) => {
        this.running.set(false);
        this.error.set(describeError(err));
      },
    });
  }

  protected open(id: string): void {
    const workflowId = id.trim();
    if (!workflowId) {
      return;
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
        this.error.set(describeError(err));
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
}
