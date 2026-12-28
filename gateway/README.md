# Tool gateway

The gateway is the controlled path for proposed tool actions.

1. [models.py](models.py) defines requests and results.
2. [secure_gateway.py](secure_gateway.py) records intent, validates
   authorization and recorded delegation issuance, checks replay state,
   invokes an allowed tool, and records the outcome.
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

The gateway and issuance receipts still use the same application's trust
boundary. This check is not independent tool observation and does not protect
actions that bypass the gateway or a compromised gateway signing key.
