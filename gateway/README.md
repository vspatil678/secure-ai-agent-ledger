# Tool gateway

The gateway is the controlled path for proposed tool actions.

1. [models.py](models.py) defines requests and results.
2. [secure_gateway.py](secure_gateway.py) records intent, validates
   authorization and recorded delegation issuance, checks replay state,
   sends an allowed tool to the independent observer, and records the outcome.
3. [tools.py](tools.py) defines the registry, descriptions, and local text
   tools.

The [research agent](../agents/research_agent/README.md) sends proposed calls
to the gateway; [authorization](../authorization/README.md) and
[audit](../audit/README.md) provide checks and records.

Each delegation in the chain must have exactly one matching, signed issuance
receipt recorded before the request intent. Missing, changed, duplicated, or
invalid issuance evidence blocks execution. A failed issuance lookup returns
`AUTHORIZATION_UNAVAILABLE`; a rejected request does not consume its replay
ID. The lookup currently reads the workflow's receipts on each authorized
request, so performance should be measured with the intended database and
workflow sizes.

Model calls also go through [model.py](model.py) and the same gateway.
The separately configured [observer](../observation/README.md) executes
requests and signs its own evidence; an independent verifier reconciles it
with gateway receipts. The gateway fails closed when the observer is
unavailable. The evidence cannot protect operations that bypass both
services, or prove independence if the services share an operator and keys.
