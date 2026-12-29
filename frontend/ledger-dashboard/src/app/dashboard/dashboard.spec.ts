import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture } from '@angular/core/testing';

import { API_BASE, AuthService } from '../auth/auth.service';
import { Receipt, VerifyReport } from '../models/models';
import { Dashboard } from './dashboard';

describe('Dashboard', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [Dashboard],
      providers: [provideHttpClient()],
    }).compileComponents();
  });

  describe('Dashboard permissions and revocation', () => {
    let fixture: ComponentFixture<Dashboard>;
    let http: HttpTestingController;
    let auth: AuthService;

    const issued: Receipt = {
      event_id: 'issue-1', workflow_id: 'wf-1', sequence_no: 1,
      event_type: 'delegation_issued', timestamp_utc: '', previous_hash: '',
      event_hash: '', signer_id: '', signature: '', delegation_id: 'delegation-1',
      agent_id: 'agent-1', issuer_id: 'root-agent', allowed_actions: ['text.word_count'],
    };

    function report(workflowId: string, receiptCount = 1): VerifyReport {
      return {
        workflow_id: workflowId, receipt_count: receiptCount, batch_count: 1, sealed_through_seq: 1,
        unsealed_receipts: 0, anchor_status: 'disabled', anchored_batches: 0,
        anchored_through_seq: 0, unanchored_batches: [], valid: true, findings: [],
        layers: { L1: [], L2: [], L3: [] },
      };
    }

    function loadWorkflow(
      workflowId: string, receipts: Receipt[], lifecycle?: VerifyReport['lifecycle'],
      extra: Partial<VerifyReport> = {},
    ): void {
      const root = fixture.nativeElement as HTMLElement;
      const input = root.querySelector<HTMLInputElement>('input[aria-label="Workflow ID"]')!;
      input.value = workflowId;
      input.dispatchEvent(new Event('input'));
      root.querySelector('form.inline')!.dispatchEvent(new Event('submit', { cancelable: true }));
      http.expectOne(`${API_BASE}/audit/${workflowId}/receipts`).flush({ workflow_id: workflowId, receipts });
      http.expectOne(`${API_BASE}/audit/${workflowId}/verify`).flush({
        ...report(workflowId, receipts.length), lifecycle, ...extra,
      });
      http.expectOne(`${API_BASE}/audit/${workflowId}/batches`).flush({ workflow_id: workflowId, batches: [] });
      fixture.detectChanges();
    }

    function clickButton(label: string): void {
      const buttons = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button'));
      const button = buttons.find((item) => item.textContent?.trim() === label);
      expect(button).toBeTruthy();
      button!.click();
      fixture.detectChanges();
    }

    beforeEach(async () => {
      await TestBed.configureTestingModule({
        imports: [Dashboard],
        providers: [provideHttpClient(), provideHttpClientTesting()],
      }).compileComponents();
      http = TestBed.inject(HttpTestingController);
      auth = TestBed.inject(AuthService);
      fixture = TestBed.createComponent(Dashboard);
    });

    afterEach(() => http.verify());

    it('shows the signed workflow initiator after the verification statistics', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [{
        ...issued, event_type: 'workflow_started', initiated_by: 'operator-1',
      }]);

      const root = fixture.nativeElement as HTMLElement;
      expect(root.querySelector('.stats')?.nextElementSibling?.textContent)
        .toContain('Started by operator-1, as recorded in the signed log.');
      expect(root.textContent).not.toContain('No initiator is recorded');
    });

    it('explains an unchecked independent anchor on hover even when the backend checked it', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued], undefined, {
        independent_verification: 'checked', independent_observed_operations: 2,
        independent_anchor_status: 'not_checked', anchor_status: 'checked',
      });
      expect(fixture.nativeElement.textContent).toContain('Independent verifier checked 2 observed operation(s).');
      const warning = (fixture.nativeElement as HTMLElement).querySelector<HTMLElement>('.warn[title]');
      expect(warning?.textContent).toContain('The independent verifier did not check the blockchain anchor.');
      expect(warning?.title).toContain('not that the anchor failed');
      expect(warning?.title).toContain('VERIFIER_BESU_RPC_URL');
      expect(warning?.title).toContain('VERIFIER_ANCHOR_CONTRACT_ADDRESS');
      expect(warning?.title).toContain('restart it and refresh verification');
    });

    it('removes the anchor warning and tooltip after the independent check completes', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued], undefined, {
        independent_verification: 'checked', independent_anchor_status: 'not_checked',
      });
      loadWorkflow('wf-1', [issued], undefined, {
        independent_verification: 'checked', independent_anchor_status: 'checked',
        independent_anchored_batches: 1,
      });
      const root = fixture.nativeElement as HTMLElement;
      expect(root.textContent).toContain('Independent verifier checked 1 on-chain anchor(s).');
      expect(root.textContent).not.toContain('The independent verifier did not check the blockchain anchor.');
      expect(root.querySelector('.warn[title]')).toBeNull();
    });

    it('shows independent authority coverage without treating partial or unchecked as complete', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      const cases = [
        { status: 'checked' as const, text: 'Independent delegation-authority checks completed' },
        { status: 'partial' as const, text: 'Independent delegation-authority verification is partial' },
        { status: 'not_checked' as const, text: 'Independent delegation-authority verification was not checked' },
      ];
      for (const { status, text } of cases) {
        loadWorkflow('wf-1', [issued], undefined, {
          independent_verification: 'checked', independent_authority: status,
        });

        expect(fixture.nativeElement.textContent).toContain(text);
      }
    });

    it('does not present incomplete evidence coverage as a green verification pass', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued], undefined, { valid: true, coverage_complete: false });
      const badge = (fixture.nativeElement as HTMLElement).querySelector('.badge')!;
      expect(badge.textContent).toContain('Checks incomplete');
      expect(badge.classList.contains('ok')).toBe(false);
      expect(fixture.nativeElement.textContent).toContain('this is not a complete verification pass');
    });

    it('shows partial receipt checkpoint coverage', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued], undefined, {
        independent_verification: 'checked', independent_checkpoint_status: 'partial',
      });
      expect(fixture.nativeElement.textContent).toContain('Receipt checkpoint coverage is partial');
    });

    it('warns when an ordinary workflow has receipts but no initiator', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued]);

      expect((fixture.nativeElement as HTMLElement).querySelector('.stats')?.nextElementSibling?.textContent)
        .toContain('No initiator is recorded for this workflow.');
    });

    it('does not warn for system chains or empty workflows', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('system-auth', [{ ...issued, event_type: 'login_succeeded' }]);
      expect(fixture.nativeElement.textContent).not.toContain('No initiator is recorded');

      loadWorkflow('wf-empty', []);
      expect(fixture.nativeElement.textContent).not.toContain('No initiator is recorded');
    });

    it('shows lifecycle status after the initiator hint when it is tracked', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      const start = { ...issued, event_type: 'workflow_started', initiated_by: 'operator-1' };
      const cases: { lifecycle: NonNullable<VerifyReport['lifecycle']>; message: string }[] = [
        { lifecycle: { state: 'finished', status: 'completed' }, message: 'Workflow finished with status completed.' },
        { lifecycle: { state: 'in_progress', status: '' }, message: 'No finish receipt yet. The workflow may still be running.' },
        { lifecycle: { state: 'unfinished', status: '' }, message: 'This workflow started but never recorded a finish.' },
      ];

      for (const { lifecycle, message } of cases) {
        loadWorkflow('wf-1', [start], lifecycle);
        const hint = (fixture.nativeElement as HTMLElement).querySelector('.stats')?.nextElementSibling;
        expect(hint?.textContent).toContain('Started by operator-1');
        expect(hint?.nextElementSibling?.textContent).toContain(message);
      }
    });

    it('does not show lifecycle status for untracked or older reports', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      for (const lifecycle of [undefined, { state: 'not_tracked', status: '' } as const]) {
        loadWorkflow('wf-1', [issued], lifecycle);
        const text = fixture.nativeElement.textContent;
        expect(text).not.toContain('Workflow finished with status');
        expect(text).not.toContain('No finish receipt yet');
        expect(text).not.toContain('never recorded a finish');
      }
    });

    it('only offers task execution to operators and revocation to admins', () => {
      auth.role.set('viewer');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued]);
      let root = fixture.nativeElement as HTMLElement;
      expect(root.textContent).toContain('not run tasks');
      expect(root.querySelector('#prompt')).toBeNull();
      expect(root.textContent).not.toContain('Revoke');

      auth.role.set('operator');
      fixture.detectChanges();
      root = fixture.nativeElement as HTMLElement;
      expect(root.querySelector('#prompt')).toBeTruthy();
      expect(root.textContent).not.toContain('Revoke');

      const run = Array.from(root.querySelectorAll('button')).find((button) => button.textContent?.trim() === 'Run task')!;
      auth.role.set('viewer');
      run.click();
      http.expectNone(`${API_BASE}/agents/execute`);

      auth.role.set('admin');
      fixture.detectChanges();
      expect(root.textContent).toContain('Revoke');
    });

    it('sends the selected provider and shows provider configuration errors', () => {
      auth.role.set('operator');
      fixture.detectChanges();
      const root = fixture.nativeElement as HTMLElement;
      const select = root.querySelector<HTMLSelectElement>('#llm-provider')!;
      select.value = 'gemini';
      select.dispatchEvent(new Event('change'));
      expect(root.textContent).toContain('Cloud providers receive the prompt');
      clickButton('Run task');
      expect(select.disabled).toBe(true);
      const request = http.expectOne(`${API_BASE}/agents/execute`);
      expect(request.request.body.llm_provider).toBe('gemini');
      request.flush(
        { detail: 'Google Gemini requires GOOGLE_API_KEY in the server configuration.' },
        { status: 503, statusText: 'Service Unavailable' },
      );
      fixture.detectChanges();
      expect(select.disabled).toBe(false);
      expect(root.textContent).toContain('Google Gemini requires GOOGLE_API_KEY');
    });

    it('opens the blocked workflow and displays memory guard findings', () => {
      auth.role.set('operator');
      fixture.detectChanges();
      clickButton('Run task');
      http.expectOne(`${API_BASE}/agents/execute`).flush({
        detail: {
          code: 'MEMORY_GUARD_BLOCKED', workflow_id: 'wf-blocked',
          message: 'Workflow wf-blocked was blocked by the memory guard.',
        },
      }, { status: 409, statusText: 'Conflict' });
      http.expectOne(`${API_BASE}/audit/wf-blocked/receipts`)
        .flush({ workflow_id: 'wf-blocked', receipts: [] });
      http.expectOne(`${API_BASE}/audit/wf-blocked/verify`).flush({
        ...report('wf-blocked', 0), valid: false,
        findings: [{ code: 'MEMORY_INSTRUCTION_SUSPECTED' }],
      });
      http.expectOne(`${API_BASE}/audit/wf-blocked/batches`)
        .flush({ workflow_id: 'wf-blocked', batches: [] });
      fixture.detectChanges();
      expect(fixture.nativeElement.textContent).toContain('blocked by the memory guard');
      expect(fixture.nativeElement.textContent).toContain('suspicious instruction pattern');
    });

    it('keeps the blocked workflow ID visible if verification is unavailable', () => {
      auth.role.set('operator');
      fixture.detectChanges();
      clickButton('Run task');
      http.expectOne(`${API_BASE}/agents/execute`).flush({
        detail: {
          code: 'MEMORY_GUARD_BLOCKED', workflow_id: 'wf-blocked',
          message: 'Workflow wf-blocked was blocked by the memory guard.',
        },
      }, { status: 409, statusText: 'Conflict' });
      http.expectOne(`${API_BASE}/audit/wf-blocked/receipts`);
      const verify = http.expectOne(`${API_BASE}/audit/wf-blocked/verify`);
      http.expectOne(`${API_BASE}/audit/wf-blocked/batches`);
      verify.flush({ detail: 'Independent verification unavailable' }, {
        status: 503, statusText: 'Service Unavailable',
      });
      fixture.detectChanges();
      expect(fixture.nativeElement.textContent).toContain('Workflow wf-blocked was blocked');
      expect(fixture.nativeElement.textContent).toContain('Independent verification unavailable');
    });

    it.each([
      { code: 'VERIFICATION_FAILED', status: 409 },
      { code: 'VERIFICATION_UNAVAILABLE', status: 503 },
    ])('preserves the executed workflow context for $code', ({ code, status }) => {
      auth.role.set('operator');
      fixture.detectChanges();
      clickButton('Run task');
      const message = 'Workflow wf-executed ran. Review its evidence before retrying any action.';
      http.expectOne(`${API_BASE}/agents/execute`).flush({
        detail: { code, workflow_id: 'wf-executed', message },
      }, { status, statusText: 'Verification failed' });
      http.expectOne(`${API_BASE}/audit/wf-executed/receipts`);
      const verify = http.expectOne(`${API_BASE}/audit/wf-executed/verify`);
      http.expectOne(`${API_BASE}/audit/wf-executed/batches`);
      verify.flush({ detail: 'Independent verification unavailable' }, {
        status: 503, statusText: 'Service Unavailable',
      });
      fixture.detectChanges();
      expect(fixture.nativeElement.textContent).toContain(message);
      expect(fixture.nativeElement.textContent).not.toContain('Request failed (HTTP');
    });

    it('cancels revocation without sending a request', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued]);
      clickButton('Revoke');
      clickButton('Cancel');
      expect(fixture.nativeElement.querySelector('#revoke-reason')).toBeNull();
      http.expectNone(`${API_BASE}/admin/delegations/delegation-1/revoke`);
    });

    it('confirms a selected reason, refreshes receipts, and displays the revocation', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued]);
      clickButton('Revoke');

      const root = fixture.nativeElement as HTMLElement;
      const select = root.querySelector<HTMLSelectElement>('#revoke-reason')!;
      select.value = 'key_compromise';
      select.dispatchEvent(new Event('change'));
      clickButton('Confirm revoke');

      const request = http.expectOne(`${API_BASE}/admin/delegations/delegation-1/revoke`);
      expect(request.request.body).toEqual({ workflow_id: 'wf-1', reason: 'key_compromise' });
      expect(root.querySelector<HTMLSelectElement>('#revoke-reason')!.disabled).toBe(true);
      request.flush({
        delegation_id: 'delegation-1', workflow_id: 'wf-1', revoked_by: 'admin-1',
        receipt_sequence_no: 2, anchor_status: 'disabled',
      });
      const revoked: Receipt = {
        ...issued, event_id: 'revoke-1', sequence_no: 2, event_type: 'delegation_revoked',
        revoked_by: 'admin-1', reason: 'key_compromise',
      };
      http.expectOne(`${API_BASE}/audit/wf-1/receipts`).flush({ workflow_id: 'wf-1', receipts: [issued, revoked] });
      http.expectOne(`${API_BASE}/audit/wf-1/verify`).flush(report('wf-1'));
      http.expectOne(`${API_BASE}/audit/wf-1/batches`).flush({ workflow_id: 'wf-1', batches: [] });
      fixture.detectChanges();

      expect(root.textContent).toContain('Recorded as receipt #2');
      expect(root.querySelector('.deleg .tag.bad')?.textContent).toContain('revoked');
      expect(root.textContent).toContain('revoked by admin-1 (key_compromise)');
      expect(root.querySelector('.deleg button')).toBeNull();
    });

    it('shows a revocation error and allows retry', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued]);
      clickButton('Revoke');
      clickButton('Confirm revoke');
      http.expectOne(`${API_BASE}/admin/delegations/delegation-1/revoke`).flush(
        { detail: 'The revocation is in effect, but its audit receipt could not be written. Repeat this request to record it.' },
        { status: 503, statusText: 'Service Unavailable' },
      );
      fixture.detectChanges();
      const root = fixture.nativeElement as HTMLElement;
      expect(root.textContent).toContain('The revocation is in effect');
      const confirm = Array.from(root.querySelectorAll('button')).find((button) => button.textContent?.trim() === 'Confirm revoke');
      expect(confirm?.disabled).toBe(false);
    });

    it('does not reopen the previous workflow when a revocation completes late', () => {
      auth.role.set('admin');
      fixture.detectChanges();
      loadWorkflow('wf-1', [issued]);
      clickButton('Revoke');
      clickButton('Confirm revoke');
      const request = http.expectOne(`${API_BASE}/admin/delegations/delegation-1/revoke`);

      loadWorkflow('wf-2', []);
      request.flush({
        delegation_id: 'delegation-1', workflow_id: 'wf-1', revoked_by: 'admin-1',
        receipt_sequence_no: 2, anchor_status: 'disabled',
      });
      fixture.detectChanges();
      const root = fixture.nativeElement as HTMLElement;
      expect(root.querySelector<HTMLInputElement>('input[aria-label="Workflow ID"]')?.value).toBe('wf-2');
      expect(root.textContent).toContain('Revoked delegation delegation-1 in workflow wf-1');
    });
  });

  it('should create the app', () => {
    const fixture = TestBed.createComponent(Dashboard);
    const app = fixture.componentInstance;
    expect(app).toBeTruthy();
  });

  it('should render title', async () => {
    const fixture = TestBed.createComponent(Dashboard);
    await fixture.whenStable();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('h1')?.textContent).toContain('AI Agent Ledger');
  });
});
