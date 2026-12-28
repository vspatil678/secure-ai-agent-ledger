# Tool gateway

The gateway is the controlled path for proposed tool actions.

1. [models.py](models.py) defines requests and results.
2. [secure_gateway.py](secure_gateway.py) records intent, validates
   authorization and replay state, invokes an allowed tool, and records the
   outcome.
3. [tools.py](tools.py) defines the registry, descriptions, and local text
   tools.

The [research agent](../agents/research_agent/README.md) sends proposed calls
to the gateway; [authorization](../authorization/README.md) and
[audit](../audit/README.md) provide checks and records.
