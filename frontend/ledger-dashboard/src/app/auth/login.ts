import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';

import { describeError } from '../services/ledger-api';
import { AuthService } from './auth.service';

@Component({
  selector: 'app-login',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <main class="login-page">
      <div class="login-layout">
        <section class="intro" aria-label="About AI Agent Ledger">
          <div class="brand">
            <span class="brand-mark" aria-hidden="true">
              <svg viewBox="0 0 32 32" fill="none"><path d="M16 3 26 7v7c0 6-4 11-10 14C10 25 6 20 6 14V7l10-4Z" stroke="currentColor" stroke-width="2"/><path d="m11.5 15.5 3 3 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </span>
            <span>AI Agent Ledger <small>SECURITY WORKSPACE</small></span>
          </div>
          <svg class="agent-illustration" viewBox="0 0 188 154" fill="none" aria-hidden="true">
            <defs>
              <g id="login-agent-icon" stroke="currentColor" stroke-width="1.35" stroke-linecap="round">
                <rect x="-10" y="-6" width="20" height="13" rx="4" />
                <path d="M0-6v-4.5M-3.3 3.6h6.6" />
                <circle cy="-11.2" r="1.1" fill="currentColor" stroke="none" />
                <circle cx="-4.3" cy="-.3" r="1.5" fill="currentColor" stroke="none" />
                <circle cx="4.3" cy="-.3" r="1.5" fill="currentColor" stroke="none" />
              </g>
            </defs>
            <rect x=".5" y=".5" width="187" height="153" rx="18" fill="#b7d2ff" fill-opacity=".05" stroke="#c0dcff" stroke-opacity=".17" />
            <path d="M95 60v20L49 92M95 80l47 12" stroke="#a4c8f5" stroke-opacity=".47" />
            <circle cx="95" cy="80" r="2" fill="#86dbe2" />
            <circle cx="95" cy="40" r="20" fill="#365d96" fill-opacity=".82" stroke="#b1d2fa" stroke-opacity=".57" />
            <circle cx="49" cy="105" r="20" fill="#255b78" fill-opacity=".86" stroke="#b1d2fa" stroke-opacity=".57" />
            <circle cx="142" cy="105" r="20" fill="#344883" fill-opacity=".86" stroke="#b1d2fa" stroke-opacity=".57" />
            <g color="#bddfff"><use href="#login-agent-icon" x="95" y="41" /></g>
            <g color="#96e8e0"><use href="#login-agent-icon" x="49" y="106" /></g>
            <g color="#becdff"><use href="#login-agent-icon" x="142" y="106" /></g>
            <g fill="#bbd3f5" font-size="8" font-weight="700" text-anchor="middle">
              <text x="95" y="74">ROOT</text>
              <text x="49" y="137">RESEARCH</text>
              <text x="142" y="137">ANALYSIS</text>
            </g>
          </svg>
          <div class="intro-content">
            <p class="eyebrow"><span></span> ACCOUNTABLE BY DESIGN</p>
            <p class="intro-heading">Clarity for every<br /><em>agent action.</em></p>
            <p class="intro-copy">A single place to run workflows, follow delegation, and verify the evidence behind every decision.</p>
            <div class="feature-list">
              <div><span class="feature-icon" aria-hidden="true">01</span><span><strong>Trace the journey</strong><small>Follow activity from request to receipt.</small></span></div>
              <div><span class="feature-icon" aria-hidden="true">02</span><span><strong>Verify the evidence</strong><small>Inspect signed records and on-chain anchors.</small></span></div>
              <div><span class="feature-icon" aria-hidden="true">03</span><span><strong>Stay in control</strong><small>Review delegations and access by role.</small></span></div>
            </div>
          </div>
          <p class="intro-footer">Built for transparent AI operations</p>
        </section>

        <section class="login" aria-labelledby="login-title">
          <div class="login-card">
            <div class="mobile-brand">
              <span class="mobile-mark" aria-hidden="true">A</span>
              <strong>AI Agent Ledger</strong>
            </div>
            <p class="form-eyebrow">YOUR WORKSPACE</p>
            <h1 id="login-title">Welcome back</h1>
            <p class="sub">Sign in to access your agent ledger.</p>

            @if (message()) {
              <div class="banner info" role="status">{{ message() }}</div>
            }
            @if (error()) {
              <div class="banner" role="alert">{{ error() }}</div>
            }

            <form (submit)="submit($event)">
              <label for="login-user">Username</label>
              <input id="login-user" type="text" autocomplete="username" placeholder="Enter your username" [value]="username()" (input)="onUser($event)" />

              <label for="login-pass">Password</label>
              <input id="login-pass" type="password" autocomplete="current-password" placeholder="Enter your password" [value]="password()" (input)="onPass($event)" />

              <button type="submit" [disabled]="busy() || !username().trim() || !password()">
                {{ busy() ? 'Signing in…' : 'Sign in' }} <span aria-hidden="true">→</span>
              </button>
            </form>
            <p class="access-note"><span aria-hidden="true">◆</span> Access is based on your assigned role.</p>
          </div>
          <p class="page-footer">AI AGENT LEDGER <span>·</span> AUDIT &amp; VERIFICATION</p>
        </section>
      </div>
    </main>
  `,
  styles: `
    :host { display: block; min-height: 100vh; color: #16233c; }
    .login-page { min-height: 100vh; padding: 24px; display: grid; place-items: center; background: #f2f5fa; }
    .login-layout { display: grid; grid-template-columns: 1.05fr 1fr; width: min(1120px, 100%); min-height: 650px; overflow: hidden; border: 1px solid #e1e7f0; border-radius: 24px; background: #fff; box-shadow: 0 28px 80px #1d315a1a; }
    .intro { position: relative; overflow: hidden; display: flex; flex-direction: column; padding: 42px 48px; color: #fff; background: radial-gradient(circle at 85% 12%, #3454a4 0, transparent 38%), linear-gradient(145deg, #121f3c, #1d2f60 70%, #213b70); }
    .intro::after { content: ''; position: absolute; width: 380px; height: 380px; right: -210px; bottom: -180px; border: 1px solid #ffffff24; border-radius: 50%; box-shadow: 0 0 0 42px #ffffff08, 0 0 0 84px #ffffff08; pointer-events: none; }
    .brand { display: flex; align-items: center; gap: 12px; font-size: 15px; font-weight: 700; letter-spacing: -.02em; }
    .brand small { display: block; margin-top: 3px; color: #aab9da; font-size: 9px; font-weight: 700; letter-spacing: .14em; }
    .brand-mark, .mobile-mark { display: grid; place-items: center; width: 42px; height: 42px; flex: 0 0 auto; border: 1px solid #ffffff38; border-radius: 13px; background: #ffffff16; color: #a7d8ff; }
    .brand-mark svg { width: 26px; height: 26px; }
    .agent-illustration { position: absolute; top: 40px; right: 24px; width: min(188px, 30%); height: auto; pointer-events: none; }
    .intro-content { margin: auto 0; padding: 45px 0; }
    .eyebrow, .form-eyebrow { margin: 0 0 19px; color: #aabbe1; font-size: 10px; font-weight: 800; letter-spacing: .16em; }
    .eyebrow span { display: inline-block; width: 7px; height: 7px; margin-right: 7px; border-radius: 50%; background: #70dfc7; }
    .intro-heading { margin: 0; font-size: clamp(32px, 4vw, 48px); font-weight: 700; line-height: 1.12; letter-spacing: -.045em; }
    .intro-heading em { color: #a9c8ff; font-style: normal; }
    .intro-copy { max-width: 375px; margin: 20px 0 30px; color: #c1cde3; font-size: 15px; line-height: 1.7; }
    .feature-list { display: grid; gap: 18px; }
    .feature-list > div { display: flex; align-items: center; gap: 13px; }
    .feature-icon { display: grid; place-items: center; width: 38px; height: 38px; border: 1px solid #ffffff26; border-radius: 12px; background: #ffffff0f; color: #a9c8ff; font-size: 10px; font-weight: 700; }
    .feature-list strong, .feature-list small { display: block; }
    .feature-list strong { font-size: 13px; }
    .feature-list small { margin-top: 3px; color: #aab9d5; font-size: 12px; }
    .intro-footer { margin: 0; color: #95a7c7; font-size: 11px; }
    .login { display: flex; flex-direction: column; justify-content: center; padding: 48px clamp(28px, 6vw, 82px); }
    .login-card { width: 100%; max-width: 390px; margin: auto; }
    .mobile-brand { display: none; align-items: center; gap: 10px; margin-bottom: 40px; font-size: 14px; }
    .mobile-mark { width: 36px; height: 36px; background: #263d75; color: #fff; font-weight: 800; }
    .form-eyebrow { margin-bottom: 12px; color: #5571ad; }
    h1 { margin: 0; color: #17243b; font-size: 30px; letter-spacing: -.04em; }
    .sub { margin: 10px 0 30px; color: #6d7a90; font-size: 14px; line-height: 1.6; }
    form { display: grid; gap: 9px; }
    label { margin-top: 7px; color: #34425a; font-size: 12px; font-weight: 700; }
    input { width: 100%; min-height: 49px; padding: 12px 14px; border: 1px solid #dce4ef; border-radius: 10px; background: #f9fbfe; color: #17243b; font: inherit; font-size: 14px; }
    input::placeholder { color: #9aa8bb; }
    :host :focus-visible { outline: 3px solid #8bb3ff; outline-offset: 2px; }
    button { display: flex; align-items: center; justify-content: center; gap: 10px; min-height: 50px; margin-top: 17px; padding: 12px; border: 0; border-radius: 10px; background: #355fd2; color: #fff; font: inherit; font-size: 14px; font-weight: 700; cursor: pointer; box-shadow: 0 7px 16px #355fd238; transition: background .18s, transform .18s; }
    button:not(:disabled):hover { background: #274ebc; transform: translateY(-1px); }
    button:disabled { opacity: .5; cursor: not-allowed; box-shadow: none; }
    .banner { margin-bottom: 16px; padding: 12px 14px; border: 1px solid #f1c6c7; border-radius: 10px; color: #a52735; background: #fff2f3; font-size: 13px; line-height: 1.5; }
    .banner.info { border-color: #dce4ef; color: #34425a; background: #f3f6fb; }
    .access-note { margin: 24px 0 0; color: #8995a7; text-align: center; font-size: 11px; }
    .access-note span { margin-right: 5px; color: #7893c3; }
    .page-footer { margin: 40px 0 0; color: #a0adbf; text-align: center; font-size: 9px; font-weight: 700; letter-spacing: .12em; }
    .page-footer span { margin: 0 5px; }
    @media (max-width: 1040px) { .agent-illustration { display: none; } }
    @media (max-width: 760px) {
      .login-page { padding: 20px; }
      .login-layout { display: block; min-height: 0; max-width: 490px; border-radius: 18px; }
      .intro { display: none; }
      .login { min-height: 560px; padding: 38px 28px; }
      .mobile-brand { display: flex; }
    }
    @media (prefers-reduced-motion: reduce) { button { transition: none; } }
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
