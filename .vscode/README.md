# Workspace editor settings

[settings.json](settings.json) enables use of the environment file in Python
terminals. It is an editor setting, not an application entry point. Follow the
[root installation guide](../README.md) for first-time setup.

## Start all services

[tasks.json](tasks.json) starts PostgreSQL and Besu, then the observer,
verifier, backend and dashboard, each in its own terminal. It is for an already
initialized Windows setup: `.venv`, installed dashboard packages, and
`observer.env` and `verifier.env` in
`%LOCALAPPDATA%\secure-ai-agent-ledger-observer`. Start Docker Desktop (and
Ollama, if used) first.

- Run it with **Tasks: Run Task** > **Start ledger app**.
- It also runs when the folder is opened, after you choose **Tasks: Manage
  Automatic Tasks** > **Allow Automatic Tasks**.
- Stop it with **Tasks: Terminate Task** > **All Running Tasks**. The containers
  keep running; use `docker compose stop` to stop them.

Stop any manually started copies first, because each service needs its port.

## Build the dashboard for production

Run **Tasks: Run Task** > **ledger: frontend production build** to create an
optimized dashboard build in `frontend/ledger-dashboard/dist/ledger-dashboard`.
This task is separate from the automatic development startup and does not
deploy or start the production build.
