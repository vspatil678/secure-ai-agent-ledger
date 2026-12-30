import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

import { Batch, ProofResponse, Receipt, RevokeReason, RevokeResult, RunResult, VerifyReport } from '../models/models';
import { environment } from '../../environments/environment';

const API = environment.apiBaseUrl.replace(/\/+$/, '');

export type LlmProvider = 'ollama' | 'gemini';

export function describeError(err: unknown): string {
  if (err instanceof HttpErrorResponse) {
    const detail = (err.error as { detail?: unknown } | null)?.detail;
    if (typeof detail === 'string') {
      return detail;
    }
    if (err.status === 0 || err.status >= 500) {
      return 'The API did not respond correctly. Check that the backend is running and reachable.';
    }
    return `Request failed (HTTP ${err.status}).`;
  }
  return 'Unexpected error.';
}

@Injectable({ providedIn: 'root' })
export class LedgerApi {
  private readonly http = inject(HttpClient);

  private audit(id: string, path: string): string {
    return `${API}/audit/${encodeURIComponent(id)}/${path}`;
  }

  runTask(
    prompt: string, provider: LlmProvider | null = null,
  ): Observable<RunResult> {
    return this.http.post<RunResult>(
      `${API}/agents/execute`,
      {
        prompt,
        ...(provider ? { llm_provider: provider } : {}),
      },
    );
  }

  receipts(id: string): Observable<{ workflow_id: string; receipts: Receipt[] }> {
    return this.http.get<{ workflow_id: string; receipts: Receipt[] }>(this.audit(id, 'receipts'));
  }

  verify(id: string): Observable<VerifyReport> {
    return this.http.get<VerifyReport>(this.audit(id, 'verify'));
  }

  batches(id: string): Observable<{ workflow_id: string; batches: Batch[] }> {
    return this.http.get<{ workflow_id: string; batches: Batch[] }>(this.audit(id, 'batches'));
  }

  proof(id: string, sequenceNo: number): Observable<ProofResponse> {
    return this.http.get<ProofResponse>(this.audit(id, `proof/${sequenceNo}`));
  }

  verifyBundle(id: string, receipts: Receipt[]): Observable<VerifyReport> {
    return this.http.post<VerifyReport>(this.audit(id, 'verify-bundle'), { receipts });
  }

    revokeDelegation(
    delegationId: string,
    workflowId: string,
    reason: RevokeReason,
  ): Observable<RevokeResult> {
    return this.http.post<RevokeResult>(
      `${API}/admin/delegations/${encodeURIComponent(delegationId)}/revoke`,
      { workflow_id: workflowId, reason },
    );
  }
}
