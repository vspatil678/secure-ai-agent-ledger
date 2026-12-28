# Analysis agent

In the workflow, [../orchestration/graph.py](../orchestration/graph.py) calls
[agent.py](agent.py) after the research agent. It builds a prompt from the
user request and research notes, creates the workflow's selected model via
[../../llm/factory.py](../../llm/factory.py), and returns `analysis_output`
for the root finalizer. Model output is not independently guaranteed correct.
