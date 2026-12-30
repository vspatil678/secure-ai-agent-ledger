import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { API_BASE } from '../auth/auth.service';
import { LedgerApi } from './ledger-api';

describe('LedgerApi', () => {
  let api: LedgerApi;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    api = TestBed.inject(LedgerApi);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('sends workflow requests to the configured API', () => {
    api.runTask('hello').subscribe();
    const request = http.expectOne(`${API_BASE}/agents/execute`);
    expect(request.request.method).toBe('POST');
    expect(request.request.body).toEqual({ prompt: 'hello' });
    request.flush({ workflow_id: 'workflow' });
  });

  it('encodes workflow IDs in audit requests', () => {
    api.verify('a/b').subscribe();
    const request = http.expectOne(`${API_BASE}/audit/a%2Fb/verify`);
    expect(request.request.method).toBe('GET');
    request.flush({ valid: true });
  });

  it('sends the selected provider with a task', () => {
    api.runTask('hello', 'gemini').subscribe();
    const request = http.expectOne(`${API_BASE}/agents/execute`);
    expect(request.request.body).toEqual({ prompt: 'hello', llm_provider: 'gemini' });
    request.flush({ workflow_id: 'workflow' });
  });

});
