# Frontend API service

[ledger-api.ts](ledger-api.ts) sends task, audit, proof, verification, and
revocation requests to the configured API origin and formats request errors.
The [dashboard](../dashboard/README.md) calls this service; the
[authentication interceptor](../auth/auth.interceptor.ts) adds the bearer
token. [ledger-api.spec.ts](ledger-api.spec.ts) checks request construction.
