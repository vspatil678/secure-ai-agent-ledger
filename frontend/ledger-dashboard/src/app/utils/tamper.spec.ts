import { Receipt } from '../models/models';
import { tamper } from './tamper';

function receipt(seq: number, type: string, status?: string): Receipt {
  return {
    event_id: `e${seq}`, workflow_id: 'wf', sequence_no: seq, event_type: type,
    timestamp_utc: '', previous_hash: '', event_hash: `h${seq}`, signer_id: 'gateway', signature: '',
    ...(status ? { status } : {}),
  };
}

const sample = [
  receipt(1, 'delegation_issued'),
  receipt(2, 'intent'),
  receipt(3, 'outcome', 'executed'),
  receipt(4, 'intent'),
  receipt(5, 'outcome', 'executed'),
];

describe('tamper', () => {
  it('edits the first outcome without touching the original', () => {
    const result = tamper(sample, 'edit');
    expect(result?.receipts.find((r) => r.sequence_no === 3)?.status).toBe('denied');
    expect(sample[2].status).toBe('executed');
  });

  it('deletes the newest request (intent and outcome)', () => {
    const result = tamper(sample, 'delete-newest');
    expect(result?.receipts.map((r) => r.sequence_no)).toEqual([1, 2, 3]);
  });

  it('deletes a middle receipt', () => {
    const result = tamper(sample, 'delete-middle');
    expect(result?.receipts.length).toBe(4);
    expect(result?.receipts.map((r) => r.sequence_no)).not.toContain(3);
  });

  it('returns null when there are too few receipts', () => {
    expect(tamper(sample.slice(0, 2), 'edit')).toBeNull();
  });
});
