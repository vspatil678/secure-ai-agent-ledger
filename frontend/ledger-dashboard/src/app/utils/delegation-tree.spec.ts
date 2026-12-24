import { delegationRows } from './delegation-tree';
import { Receipt } from '../models/models';

function issued(id: string, agent: string, parent = '', issuer = 'root-agent'): Receipt {
  return {
    event_id: `e-${id}`, workflow_id: 'wf', sequence_no: 1, event_type: 'delegation_issued',
    timestamp_utc: '', previous_hash: '', event_hash: '', signer_id: 'gateway', signature: '',
    delegation_id: id, agent_id: agent, issuer_id: issuer, parent_delegation_id: parent,
    allowed_actions: ['text.word_count'], expires_at_utc: '',
  };
}

describe('delegationRows', () => {
  it('places children under their parent with a depth', () => {
    const rows = delegationRows([
      issued('a', 'research-agent'),
      issued('b', 'analysis-agent'),
      issued('c', 'research-worker', 'a', 'research-agent'),
    ]);
    expect(rows.map((r) => [r.agentId, r.depth])).toEqual([
      ['research-agent', 0],
      ['research-worker', 1],
      ['analysis-agent', 0],
    ]);
  });

  it('flags a child whose parent issuance was never recorded', () => {
    const rows = delegationRows([issued('c', 'research-worker', 'missing', 'research-agent')]);
    expect(rows[0].parentMissing).toBe(true);
    expect(rows[0].depth).toBe(0);
  });

  it('ignores other receipt types and survives a self-referencing parent', () => {
    const other: Receipt = { ...issued('z', 'x'), event_type: 'intent' };
    const rows = delegationRows([other, issued('x', 'agent', 'x')]);
    expect(rows.length).toBe(1);
  });
});
