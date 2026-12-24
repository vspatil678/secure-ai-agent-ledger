import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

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

  it('sends workflow requests to same-origin API routes', () => {
    api.runTask('hello').subscribe();
    const request = http.expectOne('/agents/execute');
    expect(request.request.method).toBe('POST');
    expect(request.request.body).toEqual({ prompt: 'hello' });
    request.flush({ workflow_id: 'workflow' });
  });

  it('encodes workflow IDs in audit requests', () => {
    api.verify('a/b').subscribe();
    const request = http.expectOne('/audit/a%2Fb/verify');
    expect(request.request.method).toBe('GET');
    request.flush({ valid: true });
  });
});
