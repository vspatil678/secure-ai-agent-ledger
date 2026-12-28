# Model providers

[factory.py](factory.py) creates the configured LangChain chat model for
Ollama or Gemini. The API passes the provider selected for each workflow
through [agent state](../agents/orchestration/state.py); each agent uses the
factory without changing the global default. Model names and credentials are
configured server-side.

[test_connection.py](test_connection.py) is a real connection probe:
`python -m llm.test_connection`. It sends a request to the configured provider;
use only with approved data and service access. `gemini_provider.py` and
`ollama_provider.py` are currently empty placeholders; the implementations
used by the application are in `factory.py`.

Gemini sends prompt and generated content to Google. See the
[root configuration guide](../README.md#3-configure-the-local-services).
