# Research agent

[../orchestration/graph.py](../orchestration/graph.py) invokes
[agent.py](agent.py) after root delegation issuance. The agent:

1. Creates the selected LLM and finds its delegation.
2. Uses [../tool_selection.py](../tool_selection.py) and
   [../../gateway/secure_gateway.py](../../gateway/secure_gateway.py) for
   proposed tool calls.
3. Uses [../delegation_selection.py](../delegation_selection.py) and
   [../delegation_flow.py](../delegation_flow.py) for possible child
   delegations and their tool calls.
4. Produces research notes for [../analysis_agent/agent.py](../analysis_agent/agent.py).

Selection events are recorded before the corresponding proposed operations.
