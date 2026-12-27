import { HttpClient } from '@angular/common/http';
import { Injectable, computed, inject, signal } from '@angular/core';
import { Observable, tap } from 'rxjs';

import { environment } from '../../environments/environment';

export const API_BASE = environment.apiBaseUrl.replace(/\/+$/, '');

export type Role = 'viewer' | 'operator' | 'admin';

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  username: string;
  role: Role;
}

const RANK: Record<Role, number> = { viewer: 0, operator: 1, admin: 2 };

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly http = inject(HttpClient);
  private tokenValue: string | null = null; // memory only, never persisted
  private expiryTimer: ReturnType<typeof setTimeout> | null = null;

  readonly username = signal<string | null>(null);
  readonly role = signal<Role | null>(null);
  readonly sessionMessage = signal('');

  readonly isAuthenticated = computed(() => this.role() !== null);
  readonly canOperate = computed(() => this.atLeast('operator'));
  readonly isAdmin = computed(() => this.atLeast('admin'));

  get token(): string | null {
    return this.tokenValue;
  }

  login(username: string, password: string): Observable<LoginResponse> {
    return this.http
      .post<LoginResponse>(`${API_BASE}/auth/login`, { username, password })
      .pipe(tap((response) => this.start(response)));
  }

  logout(message = ''): void {
    this.clearTimer();
    this.tokenValue = null;
    this.username.set(null);
    this.role.set(null);
    this.sessionMessage.set(message);
  }

  private atLeast(minimum: Role): boolean {
    const current = this.role();
    return current !== null && RANK[current] >= RANK[minimum];
  }

  private start(response: LoginResponse): void {
    this.clearTimer();
    this.tokenValue = response.access_token;
    this.username.set(response.username);
    this.role.set(response.role);
    this.sessionMessage.set('');
    this.expiryTimer = setTimeout(
      () => this.logout('Your session expired. Please sign in again.'),
      response.expires_in * 1000,
    );
  }

  private clearTimer(): void {
    if (this.expiryTimer !== null) {
      clearTimeout(this.expiryTimer);
      this.expiryTimer = null;
    }
  }
}
