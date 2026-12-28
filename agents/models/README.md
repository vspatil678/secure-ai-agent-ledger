# Agent models

[delegation.py](delegation.py) defines the delegation record used by the root
agent and authorization code. [execution_context.py](execution_context.py)
defines execution context data. The main runtime sequence is
[root agent](../root_agent/README.md) -> signed delegation ->
[research agent](../research_agent/README.md) -> [gateway](../../gateway/README.md).
