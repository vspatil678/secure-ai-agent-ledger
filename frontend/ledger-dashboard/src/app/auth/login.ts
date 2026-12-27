import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';

import { describeError } from '../services/ledger-api';
import { AuthService } from './auth.service';

@Component({
  selector: 'app-login',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <main class="login">
      <h1>AI Agent Ledger</h1>
      <p class="sub">Sign in to continue.</p>

      @if (message()) {
        <div class="banner info" role="status">{{ message() }}</div>
      }
      @if (error()) {
        <div class="banner" role="alert">{{ error() }}</div>
      }

      <form (submit)="submit($event)">
        <label for="login-user">Username</label>
        <input id="login-user" type="text" autocomplete="username" [value]="username()" (input)="onUser($event)" />

        <label for="login-pass">Password</label>
        <input id="login-pass" type="password" autocomplete="current-password" [value]="password()" (input)="onPass($event)" />

        <button type="submit" [disabled]="busy() || !username().trim() || !password()">
          {{ busy() ? 'Signing in…' : 'Sign in' }}
        </button>
      </form>
    </main>
  `,
  styles: `
    .login { max-width: 360px; margin: 12vh auto 0; padding: 1.5rem; background: var(--card, #fff); color: var(--fg, #1b2430); border: 1px solid var(--line, #dde3ea); border-radius: 10px; font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; }
    h1 { margin: 0 0 0.25rem; font-size: 1.4rem; }
    .sub { margin: 0 0 1rem; color: var(--muted, #5b6776); }
    form { display: grid; gap: 0.5rem; }
    label { font-size: 0.9rem; }
    input { padding: 0.55rem 0.7rem; border: 1px solid var(--line, #dde3ea); border-radius: 8px; background: var(--bg, #f5f7fa); color: inherit; font: inherit; }
    button { margin-top: 0.5rem; padding: 0.55rem 0.9rem; border: 1px solid var(--accent, #1f5fbf); border-radius: 8px; background: var(--accent, #1f5fbf); color: #fff; font: inherit; cursor: pointer; }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    .banner { margin-bottom: 0.75rem; padding: 0.55rem 0.8rem; border-radius: 8px; border: 1px solid var(--bad, #b3261e); color: var(--bad, #b3261e); background: var(--bad-bg, #fdeceb); }
    .banner.info { border-color: var(--line, #dde3ea); color: var(--fg, #1b2430); background: var(--bg, #f5f7fa); }
  `,
})
export class Login {
  private readonly auth = inject(AuthService);

  protected readonly username = signal('');
  protected readonly password = signal('');
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly message = this.auth.sessionMessage;

  protected onUser(event: Event): void {
    this.username.set((event.target as HTMLInputElement).value);
  }

  protected onPass(event: Event): void {
    this.password.set((event.target as HTMLInputElement).value);
  }

  protected submit(event: Event): void {
    event.preventDefault();
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.error.set('');
    this.auth.login(this.username().trim(), this.password()).subscribe({
      next: () => {
        this.busy.set(false);
        this.password.set('');
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.password.set('');
        this.error.set(describeError(err));
      },
    });
  }
}
