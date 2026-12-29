import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { API_BASE, AuthService } from '../auth/auth.service';
import { AgentMemory } from '../models/models';
import { MemoryPanel } from './memory-panel';

describe('MemoryPanel', () => {
  let fixture: ComponentFixture<MemoryPanel>;
  let http: HttpTestingController;
  let auth: AuthService;
  const entry: AgentMemory = {
    memory_id: 'memory-1', owner: 'operator-1', workflow_id: 'workflow-1',
    field: 'research_output', content: 'Reviewed research notes', status: 'approved',
    created_at: '', expires_at: '2027-01-28', approved_by: 'admin-1',
  };

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [MemoryPanel], providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
    auth = TestBed.inject(AuthService);
    auth.username.set('operator-1');
    auth.role.set('operator');
    fixture = TestBed.createComponent(MemoryPanel);
    fixture.detectChanges();
  });

  afterEach(() => http.verify());

  function load(entries: AgentMemory[], enabled = true): void {
    fixture.nativeElement.querySelector('button').click();
    http.expectOne(`${API_BASE}/memory`).flush({ enabled, entries });
    fixture.detectChanges();
  }

  it('only offers approved account-owned memory for explicit selection', () => {
    const selected = vi.fn();
    fixture.componentInstance.selectionChange.subscribe(selected);
    load([entry, { ...entry, memory_id: 'other', owner: 'operator-2' }, {
      ...entry, memory_id: 'pending', status: 'pending',
    }]);
    const checkboxes = fixture.nativeElement.querySelectorAll('article input[type="checkbox"]');
    expect(checkboxes.length).toBe(1);
    checkboxes[0].click();
    expect(selected).toHaveBeenLastCalledWith(['memory-1']);
    expect(fixture.nativeElement.textContent).not.toContain('Approve memory');
  });

  it('allows admins to review other accounts but not their own pending memory', () => {
    auth.username.set('admin-1');
    auth.role.set('admin');
    load([{ ...entry, status: 'pending' }, {
      ...entry, memory_id: 'own', status: 'pending', owner: 'admin-1',
    }]);
    const buttons = Array.from(fixture.nativeElement.querySelectorAll('button')) as HTMLButtonElement[];
    const approve = buttons.filter((button) => button.textContent?.trim() === 'Approve memory');
    expect(approve.length).toBe(1);
    approve[0].click();
    http.expectOne(`${API_BASE}/memory/memory-1/approve`).flush({ status: 'approved' });
    http.expectOne(`${API_BASE}/memory`).flush({ enabled: true, entries: [entry] });
  });

  it('shows disabled configuration and storage failures instead of empty success', () => {
    load([], false);
    expect(fixture.nativeElement.textContent).toContain('Persistent memory is disabled');
    fixture.nativeElement.querySelector('button').click();
    http.expectOne(`${API_BASE}/memory`).flush(
      { detail: 'Memory storage or audit witness unavailable' },
      { status: 503, statusText: 'Unavailable' },
    );
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role="alert"]').textContent).toContain('Memory storage');
  });
});
