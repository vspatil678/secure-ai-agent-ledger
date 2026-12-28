# Dashboard utilities

- [delegation-tree.ts](delegation-tree.ts) derives displayed delegation rows
  from receipts.
- [finding-text.ts](finding-text.ts) maps finding codes to descriptions.
- [tamper.ts](tamper.ts) creates a modified copy for the dashboard's
  verification simulation; it does not edit stored receipts.

[../dashboard/dashboard.ts](../dashboard/dashboard.ts) uses these helpers.
Adjacent `.spec.ts` files test the applicable utilities.
