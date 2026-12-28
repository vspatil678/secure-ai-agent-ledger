# Agent orchestration

[state.py](state.py) declares workflow state. [graph.py](graph.py) constructs
and compiles the LangGraph sequence:

`root_plan` -> `research_agent` -> `analysis_agent` -> `root_finalize`.

The graph is invoked by [../../backend/app/api/routes/agents.py](../../backend/app/api/routes/agents.py).
The provider selected for the request is carried in the graph state; it does
not change the global configured default.
