# Agents

The LangGraph workflow turns one user request into a research result, an
analysis, and a final response. Start with the [repository execution flow](../README.md#execution-flow).

## File sequence

1. [orchestration/graph.py](orchestration/graph.py) defines the sequence and
   [state.py](orchestration/state.py) defines shared state.
2. [root_agent/agent.py](root_agent/agent.py) issues root delegations.
3. [research_agent/agent.py](research_agent/agent.py) uses the selected LLM,
   [tool_selection.py](tool_selection.py), [delegation_selection.py](delegation_selection.py),
   and [delegation_flow.py](delegation_flow.py). Tool execution goes through
   [the gateway](../gateway/README.md).
4. [analysis_agent/agent.py](analysis_agent/agent.py) analyzes the notes.
5. `root_finalize` in [root_agent/agent.py](root_agent/agent.py) produces the
   response. The selected provider comes from [llm/factory.py](../llm/factory.py).

Research and analysis outputs pass through the
[memory guard](orchestration/README.md) before downstream use.

[models/](models/README.md) contains delegation and execution-context models.
An `__init__.py` makes a directory a Python package; it is not a separate
workflow step.
