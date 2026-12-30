# Independent tool observer

The observer is a separate FastAPI process that executes allowed local text
tools and model requests for the gateway. It writes signed start and finish
records to its own persistent SQLite database. Arguments and outputs are sent
to the observer but only their hashes are stored in the observation records.
Model providers still receive the content required to answer a request.
Hashes are not encryption: predictable inputs and outputs can be guessed.

The gateway requires an observer and fails closed if it cannot authenticate
its evidence. A failed or timed-out call may already have executed:
`OBSERVER_OUTCOME_UNKNOWN` does **not** mean it is safe to repeat an action.
The verifier reads evidence using a different token and detects discrepancies
with gateway receipts. The observer retains evidence independently of the
gateway's receipt store, but an operator able to alter its database or bypass
the gateway and observer can still undermine completeness.
The gateway allows 300 seconds for a model response and 15 seconds for other
observed tool responses; a model that exceeds the limit has an unknown outcome.
Optional independently stored receipt checkpoints are described in the
[verifier guide](../verification/README.md); they require additional
configuration and do not enforce an agent network boundary.
The checkpoint writer can also request a signed `POST /checkpoints/head`
confirmation of an expected sequence/hash. The persistent-memory service
contains a hardened-read check using this confirmation, but persistent-memory
selection and review are not currently exposed by the API or dashboard.

## Local setup

Complete backend installation and configure the persistent gateway keys in
the [main README](../README.md) first. Use a new private directory **outside
the repository and outside `KEY_STORE_DIR`**, with Windows permissions
restricted to the local operator. Do not reuse a shared database or replace
an existing observer key. On Windows, the key generator's file mode does not
set an access-control list; secure the directory with Windows ACLs.

In a PowerShell session at the repository root, set `OBSERVER_KEY_FILE` to a
new file in that directory and `OBSERVER_DB_PATH` to a dedicated persistent
database path in the same directory. Generate the encrypted key once:

```powershell
$env:OBSERVER_KEY_FILE = '<private-directory>\observer.key'
$env:OBSERVER_DB_PATH = '<private-directory>\observer.sqlite'
$env:OBSERVER_PUBLIC_KEY = & .\.venv\Scripts\python.exe -m observation.generate_key --key $env:OBSERVER_KEY_FILE
```

The command prompts twice for a passphrase of at least 12 characters and
outputs only the public key. If the file exists it fails without overwriting.
Back up the key and database securely; changing keys or losing evidence
prevents reliable verification of past observations.

Provide the same passphrase to the observer as `OBSERVER_KEY_PASSPHRASE`
through a secure local secret mechanism. Set the following random, distinct
ASCII tokens (each at least 32 characters) in this session:

```powershell
$env:OBSERVER_EXECUTE_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:OBSERVER_READ_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:VERIFIER_API_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:OBSERVER_URL = 'http://127.0.0.1:8082'
$env:VERIFIER_URL = 'http://127.0.0.1:8081'
$env:VERIFIER_OBSERVER_URL = $env:OBSERVER_URL
$env:VERIFIER_OBSERVER_READ_TOKEN = $env:OBSERVER_READ_TOKEN
$env:VERIFIER_OBSERVER_PUBLIC_KEY = $env:OBSERVER_PUBLIC_KEY
```

Set `VERIFIER_GATEWAY_PUBLIC_KEY` and `VERIFIER_AGENT_PUBLIC_KEYS` as explained in the
[verifier guide](../verification/README.md). Start the observer, verifier, and
API in separate terminals inheriting the required environment variables:
For local development, opening them with `Start-Process powershell.exe` from
the configured parent session inherits its environment; this shares the
secrets between the processes and is not production isolation.

```powershell
.\.venv\Scripts\python.exe -m uvicorn observation.service:create_app --factory --host 127.0.0.1 --port 8082
.\.venv\Scripts\python.exe -m uvicorn verification.service:create_app --factory --host 127.0.0.1 --port 8081
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --port 8080
```

Run each line in its own terminal, not sequentially in one terminal. The
observer and verifier expose unauthenticated `/health` readiness endpoints.
The observer also needs the same provider/model configuration as the backend
(loaded from the root `.env`) and network access to the selected model.
Keep tokens and passphrases out of source control and logs; save them in an
appropriate secret manager if they must survive a restart.

### Restart an initialized local setup

If your setup stores separate `observer.env`, `verifier.env`, and `backend.env`
files in `%LOCALAPPDATA%\secure-ai-agent-ledger-observer`, start these commands
in separate terminals from the repository root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn observation.service:create_app --factory --host 127.0.0.1 --port 8082 --env-file "$env:LOCALAPPDATA\secure-ai-agent-ledger-observer\observer.env"
.\.venv\Scripts\python.exe -m uvicorn verification.service:create_app --factory --host 127.0.0.1 --port 8081 --env-file "$env:LOCALAPPDATA\secure-ai-agent-ledger-observer\verifier.env"
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8080
```

For the backend command to load the private configuration automatically, set
`PRIVATE_SERVICE_ENV_FILE` in the root `.env` to the absolute path of
`backend.env`. The path is not a secret, but the file it points to contains
credentials and must remain protected. Alternatively, omit that setting and
pass `--env-file` with the path when starting the backend. Environment
variables take precedence over both files. A configured private file that is
missing prevents startup rather than silently disabling verification.

Do not start a second copy of a service that is already running. Keep this
directory restricted to the Windows user and back it up securely.

Local processes and inherited environment variables are a development setup,
not independent security owners. Deployment requires separately controlled
services, storage and keys, restricted execute/read credentials, authenticated
HTTPS, and network controls preventing direct or bypass execution.
