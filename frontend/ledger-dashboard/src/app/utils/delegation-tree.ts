import { Receipt } from '../models/models';

export interface DelegationRow {
  delegationId: string;
  agentId: string;
  issuerId: string;
  allowedActions: string[];
  expiresAtUtc: string;
  depth: number;
  parentMissing: boolean;
}

const idOf = (r: Receipt): string => r.delegation_id ?? '';
const parentOf = (r: Receipt): string => r.parent_delegation_id ?? '';

export function delegationRows(receipts: Receipt[]): DelegationRow[] {
  const byId = new Map<string, Receipt>();
  for (const r of receipts) {
    if (r.event_type === 'delegation_issued' && idOf(r) !== '' && !byId.has(idOf(r))) {
      byId.set(idOf(r), r);
    }
  }

  const children = new Map<string, Receipt[]>();
  const roots: Receipt[] = [];
  for (const r of byId.values()) {
    const parent = parentOf(r);
    if (parent !== '' && parent !== idOf(r) && byId.has(parent)) {
      const siblings = children.get(parent) ?? [];
      siblings.push(r);
      children.set(parent, siblings);
    } else {
      roots.push(r);
    }
  }

  const rows: DelegationRow[] = [];
  const visited = new Set<string>();
  const walk = (r: Receipt, depth: number): void => {
    const id = idOf(r);
    if (visited.has(id)) {
      return;
    }
    visited.add(id);
    rows.push({
      delegationId: id,
      agentId: r.agent_id ?? '?',
      issuerId: r.issuer_id ?? '?',
      allowedActions: r.allowed_actions ?? [],
      expiresAtUtc: r.expires_at_utc ?? '',
      depth,
      parentMissing: parentOf(r) !== '' && !byId.has(parentOf(r)),
    });
    for (const child of children.get(id) ?? []) {
      walk(child, depth + 1);
    }
  };
  for (const root of roots) {
    walk(root, 0);
  }
  return rows;
}
