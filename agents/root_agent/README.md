# Root agent

[agent.py](agent.py) participates twice in
[../orchestration/graph.py](../orchestration/graph.py):

1. `root_plan` constructs and signs research and analysis delegations, then
   records their issuance.
2. After research and analysis, `root_finalize` uses the selected model to
   combine the user request and agent outputs into the final response.

Delegation models are in [../models/](../models/README.md); issuance and
identity helpers are in [../../authorization/](../../authorization/README.md).
