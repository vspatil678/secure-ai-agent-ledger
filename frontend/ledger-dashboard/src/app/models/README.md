# Frontend data models

[models.ts](models.ts) declares TypeScript interfaces for receipts, batches,
verification reports, proofs, task results, and revocation. The
[API service](../services/ledger-api.ts) receives these shapes and the
[dashboard](../dashboard/README.md) renders them. Backend response contracts
are defined in the corresponding API routes and models.
