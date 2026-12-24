import { Receipt } from '../models/models';

export type TamperKind = 'edit' | 'delete-middle' | 'delete-newest';

export interface TamperResult {
  receipts: Receipt[];
  description: string;
}

const MIN_RECEIPTS = 3;

/** Returns an altered COPY of the receipts. The input is never modified. */
export function tamper(original: Receipt[], kind: TamperKind): TamperResult | null {
  if (original.length < MIN_RECEIPTS) {
    return null;
  }
  const receipts: Receipt[] = JSON.parse(JSON.stringify(original));

  switch (kind) {
    case 'edit': {
      const target = receipts.find((r) => r.event_type === 'outcome');
      if (!target) {
        return null;
      }
      const before = target.status ?? 'unknown';
      target.status = before === 'denied' ? 'executed' : 'denied';
      return {
        receipts,
        description: `Changed receipt #${target.sequence_no} (an outcome) from "${before}" to "${target.status}".`,
      };
    }
    case 'delete-middle': {
      const [removed] = receipts.splice(Math.floor(receipts.length / 2), 1);
      return {
        receipts,
        description: `Deleted receipt #${removed.sequence_no} from the middle of the log.`,
      };
    }
    case 'delete-newest': {
      const last = receipts[receipts.length - 1];
      const previous = receipts[receipts.length - 2];
      const dropPair = last.event_type === 'outcome' && previous.event_type === 'intent';
      const removed = receipts.splice(dropPair ? -2 : -1);
      return {
        receipts,
        description: dropPair
          ? `Deleted the newest request (receipts #${removed[0].sequence_no} and #${removed[1].sequence_no}).`
          : `Deleted the newest receipt (#${removed[0].sequence_no}).`,
      };
    }
  }
}
