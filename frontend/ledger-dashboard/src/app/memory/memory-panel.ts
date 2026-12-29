import { ChangeDetectionStrategy, Component, inject, input, output, signal } from '@angular/core';

import { AuthService } from '../auth/auth.service';
import { AgentMemory } from '../models/models';
import { LedgerApi, describeError } from '../services/ledger-api';

@Component({
  selector: 'app-memory-panel',
  templateUrl: './memory-panel.html',
  styleUrl: './memory-panel.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class MemoryPanel {
  protected readonly auth = inject(AuthService);
  private readonly api = inject(LedgerApi);
  readonly disabled = input(false);
  readonly selectionChange = output<string[]>();
  readonly rememberChange = output<boolean>();
  protected readonly enabled = signal(false);
  protected readonly loaded = signal(false);
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly entries = signal<AgentMemory[]>([]);
  protected readonly selected = signal<string[]>([]);
  protected readonly remember = signal(false);

  protected refresh(): void {
    if (this.busy() || this.disabled()) {
      return;
    }
    this.busy.set(true);
    this.error.set('');
    this.api.memories().subscribe({
      next: (response) => {
        this.enabled.set(response.enabled);
        this.loaded.set(true);
        this.entries.set(response.entries);
        const eligible = new Set(response.entries.filter(
          (entry) => entry.owner === this.auth.username() && entry.status === 'approved',
        ).map((entry) => entry.memory_id));
        this.selected.update((ids) => ids.filter((id) => eligible.has(id)));
        this.selectionChange.emit(this.selected());
        if (!response.enabled) {
          this.remember.set(false);
          this.rememberChange.emit(false);
        }
        this.busy.set(false);
      },
      error: (error: unknown) => {
        this.busy.set(false);
        this.error.set(describeError(error));
      },
    });
  }

  protected select(entry: AgentMemory, event: Event): void {
    if (this.disabled() || this.busy() || entry.owner !== this.auth.username() || entry.status !== 'approved') {
      return;
    }
    const checked = (event.target as HTMLInputElement).checked;
    this.selected.update((ids) => checked ? [...ids, entry.memory_id].slice(0, 5) : ids.filter((id) => id !== entry.memory_id));
    this.selectionChange.emit(this.selected());
  }

  protected onRemember(event: Event): void {
    if (!this.enabled() || this.disabled()) {
      return;
    }
    this.remember.set((event.target as HTMLInputElement).checked);
    this.rememberChange.emit(this.remember());
  }

  protected review(entry: AgentMemory, action: 'approve' | 'revoke'): void {
    if (this.busy() || this.disabled()) {
      return;
    }
    this.busy.set(true);
    this.error.set('');
    this.api.reviewMemory(entry.memory_id, action).subscribe({
      next: () => {
        this.busy.set(false);
        this.refresh();
      },
      error: (error: unknown) => {
        this.busy.set(false);
        this.error.set(describeError(error));
      },
    });
  }
}
