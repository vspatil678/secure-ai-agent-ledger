# FastAPI application

[core/config.py](core/config.py) loads settings from the environment and root
`.env`. [main.py](main.py) validates authentication configuration, creates
the application, registers [API routes](api/routes/README.md), and configures
CORS. [models/](models/README.md) defines agent request and response data.

The backend listens only while its Uvicorn process is running. `/health` is a
basic health endpoint; `/docs` is exposed only when `Secure_AI_Agent_Ledger_DEBUG` is enabled.
