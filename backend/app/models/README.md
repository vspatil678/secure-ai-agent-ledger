# API models

[agent.py](agent.py) defines the agent execution request and response.
`AgentRequest` accepts a prompt and an optional `ollama` or `gemini` provider;
omitting the provider uses the server default. The
[agents route](../api/routes/agents.py) validates the request, invokes the
workflow, and returns an `AgentResponse`.
