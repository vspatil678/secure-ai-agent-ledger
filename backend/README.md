# Backend

The FastAPI application is started from the repository root:

```powershell
python -m uvicorn backend.app.main:app --reload --port 8080
```

Install dependencies from [requirements.txt](requirements.txt) and configure
services as described in the [root installation guide](../README.md#installation-windows-and-powershell).

Runtime sequence: [app/main.py](app/main.py) loads configuration and routers ->
[app/api/routes/](app/api/routes/README.md) handles requests -> agents, audit,
storage, and optional blockchain services. [tests/](tests/README.md) contains
backend tests.
