# Dashboard

[dashboard.html](dashboard.html) defines the task, workflow, verification,
delegation, receipts, and anchoring views.
[dashboard.ts](dashboard.ts) manages their state and actions;
[dashboard.css](dashboard.css) styles them.

Execution: choose the model provider and prompt -> `run()` calls
[../services/ledger-api.ts](../services/ledger-api.ts) -> on success,
`open()` loads receipts, verification, and batches -> the template displays
the results. Role checks control task execution and administrator revocation.
Cloud providers receive prompt and agent-generated content.

[dashboard.spec.ts](dashboard.spec.ts) covers key interactions and states.
