import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { authInterceptor } from './auth.interceptor';
import { API_BASE, AuthService, Role } from './auth.service';
import { Login } from './login';

function setup() {
  TestBed.configureTestingModule({
    providers: [provideHttpClient(withInterceptors([authInterceptor])), provideHttpClientTesting()],
  });
  return {
    auth: TestBed.inject(AuthService),
    http: TestBed.inject(HttpClient),
    ctrl: TestBed.inject(HttpTestingController),
  };
}

function signIn(auth: AuthService, ctrl: HttpTestingController, role: Role = 'operator'): void {
  auth.login('ledger-user', 'a-password').subscribe();
  ctrl.expectOne(`${API_BASE}/auth/login`).flush({
    access_token: 'tok-123',
    token_type: 'bearer',
    expires_in: 900,
    username: 'ledger-user',
    role,
  });
}

const stored = (s: Storage): string =>
  Array.from({ length: s.length }, (_, i) => s.getItem(s.key(i) as string)).join('|');

describe('auth', () => {
  afterEach(() => TestBed.inject(AuthService).logout());

  it('starts signed out', () => {
    const { auth } = setup();
    expect(auth.isAuthenticated()).toBe(false);
    expect(auth.token).toBeNull();
  });

  describe('login illustration', () => {
    it('shows the agent roles as a decorative graphic', () => {
      TestBed.configureTestingModule({ imports: [Login], providers: [provideHttpClient()] });
      const fixture = TestBed.createComponent(Login);
      fixture.detectChanges();

      const illustration = (fixture.nativeElement as HTMLElement).querySelector('.agent-illustration');
      expect(illustration?.getAttribute('aria-hidden')).toBe('true');
      expect(illustration?.textContent).toContain('ROOT');
      expect(illustration?.textContent).toContain('RESEARCH');
      expect(illustration?.textContent).toContain('ANALYSIS');
    });
  });

  it('signs in with the role from the server and never persists the token', () => {
    const { auth, ctrl } = setup();
    signIn(auth, ctrl, 'operator');
    expect(auth.isAuthenticated()).toBe(true);
    expect(auth.canOperate()).toBe(true);
    expect(auth.isAdmin()).toBe(false);
    expect(stored(localStorage)).not.toContain('tok-123');
    expect(stored(sessionStorage)).not.toContain('tok-123');
  });

  it('viewer cannot operate, admin can do everything', () => {
    const viewer = setup();
    signIn(viewer.auth, viewer.ctrl, 'viewer');
    expect(viewer.auth.canOperate()).toBe(false);
    viewer.auth.logout();

    signIn(viewer.auth, viewer.ctrl, 'admin');
    expect(viewer.auth.canOperate()).toBe(true);
    expect(viewer.auth.isAdmin()).toBe(true);
  });

  it('a failed login leaves the user signed out without a session message', () => {
    const { auth, ctrl } = setup();
    auth.login('x', 'y').subscribe({ error: () => undefined });
    ctrl.expectOne(`${API_BASE}/auth/login`).flush(
      { detail: 'Invalid credentials' },
      { status: 401, statusText: 'Unauthorized' },
    );
    expect(auth.isAuthenticated()).toBe(false);
    expect(auth.sessionMessage()).toBe('');
  });

  it('attaches the token to API requests only', () => {
    const { auth, http, ctrl } = setup();
    signIn(auth, ctrl);

    http.get(`${API_BASE}/audit/wf-1/verify`).subscribe();
    const own = ctrl.expectOne(`${API_BASE}/audit/wf-1/verify`);
    expect(own.request.headers.get('Authorization')).toBe('Bearer tok-123');
    own.flush({});

    http.get('https://other.example/data').subscribe();
    const other = ctrl.expectOne('https://other.example/data');
    expect(other.request.headers.get('Authorization')).toBeNull();
    other.flush({});
  });

  it('signs out with a message when the API answers 401', () => {
    const { auth, http, ctrl } = setup();
    signIn(auth, ctrl);

    http.get(`${API_BASE}/audit/wf-1/verify`).subscribe({ error: () => undefined });
    ctrl.expectOne(`${API_BASE}/audit/wf-1/verify`).flush(
      { detail: 'Authentication required' },
      { status: 401, statusText: 'Unauthorized' },
    );

    expect(auth.isAuthenticated()).toBe(false);
    expect(auth.token).toBeNull();
    expect(auth.sessionMessage()).not.toBe('');
  });

  it('stays signed in on 403', () => {
    const { auth, http, ctrl } = setup();
    signIn(auth, ctrl, 'viewer');

    http.post(`${API_BASE}/agents/execute`, {}).subscribe({ error: () => undefined });
    ctrl.expectOne(`${API_BASE}/agents/execute`).flush(
      { detail: 'Insufficient role' },
      { status: 403, statusText: 'Forbidden' },
    );

    expect(auth.isAuthenticated()).toBe(true);
  });

  it('logout clears everything', () => {
    const { auth, ctrl } = setup();
    signIn(auth, ctrl);
    auth.logout();
    expect(auth.isAuthenticated()).toBe(false);
    expect(auth.token).toBeNull();
    expect(auth.username()).toBeNull();
  });
});
