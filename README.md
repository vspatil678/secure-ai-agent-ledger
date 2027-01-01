# Secure AI Agent Ledger

An application for running a small team of AI agents while recording and
verifying their activity. The Angular dashboard talks to a FastAPI backend. A
LangGraph workflow delegates research and analysis, and a controlled gateway
checks tool requests. The backend records signed audit receipts, groups them
into batches, and can anchor batch commitments on a local Hyperledger Besu
development chain.

This is a development and evaluation project, not a production security
guarantee. Model answers may be incorrect, a disabled or unavailable anchor
does not provide an on-chain check, and the included Besu network is a
single-validator development network.

## What has been built and improved

- Sign-in with viewer, operator, and admin roles, login rate limiting, and
  authentication audit events.
- A dashboard to run tasks, browse workflows, verify evidence, inspect receipts
  and proofs, and simulate changes to a copy of the evidence.
- Per-task selection of the configured server default, local Ollama, or Google
  Gemini. The configured provider and model are recorded in the start receipt.
- Signed delegation records, a tool allow-list, authorization checks,
  revocation, and replay checks.
- Hash-only provenance and heuristic suspicious-instruction checks on research
  and analysis handoffs; flagged handoffs stop the workflow and appear as
  audit findings.
- Signed workflow receipts, lifecycle events, batch commitments, optional Besu
  anchors, and layered verification reports.
- A separate tool observer and public-key-only verifier that reconcile
  independent execution evidence and can independently read Besu anchors.
- Persistent-memory storage and review components are present, but the
  execution API and dashboard do not currently expose an end-to-end memory
  workflow. Do not rely on enabling `MEMORY_ENABLED` to provide one.
- An optional complete-evidence profile that requires receipt witnessing,
  independent verification, and anchoring for a successful execution response.
- PostgreSQL-backed persistence, a local development chain, and automated
  backend and frontend tests. The memory backend is intended for tests and
  ephemeral use.
- Setup and workflow improvements include PostgreSQL schema initialization,
  authenticated API tests, lifecycle and initiator visibility, system-audit
  sealing, and idle-workflow sweeping.

## Algorithms and techniques

| Algorithm / technique | How the project uses it | Implementation |
| --- | --- | --- |
| **SHA-256** | Hashes audit records and links receipts to their predecessors. | [crypto.py](authorization/crypto.py), [receipts.py](audit/receipts.py) |
| **Ed25519** | Signs and verifies audit receipts and agent delegations. | [identity.py](authorization/identity.py) |
| **Merkle tree** | Groups receipt hashes into batch commitments and provides inclusion proofs. | [merkle.py](audit/merkle.py) |
| **scrypt** | Hashes user passwords for storage and verifies login attempts. | [passwords.py](auth/passwords.py) |
| **HS256** | Signs and verifies user authentication tokens. | [tokens.py](auth/tokens.py) |
| **QBFT** | Provides consensus for the optional local Besu network, configured with one development validator. | [qbftConfigFile.json](besu/qbftConfigFile.json) |
| **Keccak-256** | Derives an on-chain key from each workflow ID. | [besu_client.py](blockchain/besu_client.py) |
| **Pattern matching** | Flags certain suspicious instructions in agent handoffs; it is not a general-purpose poisoning detector. | [memory_guard.py](agents/orchestration/memory_guard.py) |

For AI, configurable Ollama or Gemini models generate agent responses;
[LangGraph](agents/orchestration/graph.py) coordinates their workflow.

## Execution flow

1. `frontend/ledger-dashboard/src/main.ts` bootstraps the dashboard.
   `app/app.ts` shows the login or dashboard according to authentication state.
2. `app/auth/login.ts` calls `auth.service.ts`, which posts to
   `backend/app/api/routes/auth.py`. The backend validates the user and
   password, records a successful login, and returns a short-lived token.
   `auth.interceptor.ts` attaches that token to API requests.
3. An operator selects a provider and enters a prompt in
   `app/dashboard/dashboard.html`. `dashboard.ts` and
   `app/services/ledger-api.ts` send it to `POST /agents/execute`.
4. `backend/app/api/routes/agents.py` checks the role and provider, creates a
   workflow ID, and writes a `workflow_started` receipt. The receipt contains
   the initiator, prompt hash and length, provider, and model, not the prompt
   itself.
5. `agents/orchestration/graph.py` runs `root_plan`, `research_agent`,
   `analysis_agent`, and `root_finalize` in that order. Model calls use the
   selected provider through the gateway and observer. Research can propose tools
   and child delegations; proposals are checked before use. Research and
   analysis handoffs are checked against signed model-outcome hashes and
   scanned for selected suspicious instruction patterns before consumption.
6. `gateway/secure_gateway.py` records tool intent, checks the delegation,
   permissions, revocation and replay state, records the authorization
   decision, sends allowed requests to
   `observation/service.py`, and records the signed observed outcome.
7. The API records `workflow_finished`, seals pending receipts with
   `audit/batches.py`, attempts configured anchoring through
   `blockchain/anchoring.py`, and returns the result and workflow ID.
8. The dashboard loads `/audit/{workflow_id}/receipts`, `/verify`, and
   `/batches`. `audit/verifier.py`, `audit/anchor_verify.py`, and the audit
   route combine local checks with the separately running verifier's checks
   of observer records, recorded delegation authority when agent keys are
   pinned, and, when configured, independently read anchors.
   Proof and copy-based simulation requests are available separately.

Gemini sends the prompt and agent-generated content to Google. Use it only with
data you are authorized to send to that provider. An Ollama endpoint is local
only if `OLLAMA_BASE_URL` points to a local service.

The handoff guard checks temporary research and analysis text, not the user
prompt or the final answer. The separate persistent-memory service also uses
its content scanner, but is not integrated into the app's memory workflow.
The scanner can miss semantic or disguised poisoning and can block benign
discussion of attacks.
Hashes are not encryption. A compromised gateway, signer, or observer is outside
the handoff-provenance guarantee.

See the [current architecture guide](docs/docs/architecture/README.md)
and [verifier guide](verification/README.md) for historical authority coverage
and its limitations. Optional receipt checkpoints detect missing witnessed
records; they do not prevent bypassing the gateway. The local services remain
under the same operator.

## Gap controls and their acceptance boundary

The controls address the monitored prototype path, not universal agent security.
The [combined evaluation](evaluation/README.md) references two test modules
that are absent from this checkout, so its earlier G1-G7 results must not be
treated as a current passing result.

| Gap | Enforced control | Remaining boundary |
| --- | --- | --- |
| G1: missing audit records | Required receipt checkpoints in complete-evidence mode; unwitnessed intents and legacy uncheckpointed writes are rejected. | Actions outside the gateway/observer require OS or network confinement; a local administrator can bypass application controls. |
| G2: unauthorized delegation | Signed issuance, chain, identity, scope, and expiry checks before execution. | Signing-key and host compromise are outside the guarantee. |
| G3: revoked permissions | Revocation checked before execution. | Revocation does not cancel an already in-flight operation. |
| G4: independent verification | Authenticated verifier capability preflight and mandatory complete authority/checkpoint/anchor coverage in hardened mode. | Separate processes are not separately administered infrastructure; configure independent owners for that claim. |
| G5: cross-agent trust | Recipient-bound handoffs, source signatures/hashes, and signed consumption receipts checked locally and independently. | Authentic content is not necessarily accurate; review and prompt boundaries are not semantic proofs. |
| G6: memory poisoning | Handoff scanning and persistent-memory service components exist. | Persistent-memory API and dashboard integration are missing; review and reuse are not available end to end. |
| G7: combined evaluation | A grouped regression/integration runner is present. | The runner references missing test modules; earlier passing results do not establish current coverage. |

### Complete evidence, locally or after deployment

Default development behavior is preserved with `REQUIRE_COMPLETE_EVIDENCE=false`.
The dashboard distinguishes **Checks incomplete** from a complete verification
pass even when no findings were detected. To enforce the monitored-path criteria:

1. Use PostgreSQL, persistent encrypted signing keys, and `Secure_AI_Agent_Ledger_DEBUG=false`.
2. Configure backend observer, checkpoint, and verifier connections as described
   in the [observer guide](observation/README.md). Enable checkpoints in all three
   services. Pin all delegation signer public keys in the verifier.
3. Configure Besu anchoring in the backend and both
   `VERIFIER_BESU_RPC_URL` and `VERIFIER_ANCHOR_CONTRACT_ADDRESS` in the
   **verifier process environment**. Its variables are not inherited from the
   backend's settings file automatically.
4. Set `REQUIRE_COMPLETE_EVIDENCE=true` in backend configuration and restart it.
   The backend checks verifier capabilities before running, then verifies
   sealed/anchored evidence before returning a successful result. A failure at
   this final step does not undo operations that already ran; do not retry an
   external action blindly.

Existing uncheckpointed workflows are not silently upgraded. Keep them for
historical inspection in development mode; begin new workflows under the
hardened configuration. Retain all existing keys and evidence stores.

These settings are cloud-neutral. On one machine use loopback services and
restricted per-service directories/accounts. On separate machines use HTTPS,
protected service-specific secrets, persistent volumes, backups, exact CORS
origins, and separately controlled observer/verifier identities. Enforce egress
restrictions outside this application so agents cannot access tools/providers
except through the observer. The included single-validator chain remains a
development chain; no production consensus or network-isolation certification
is implied.

### Persistent memory status

The optional persistent-memory service, schema, and verification components
exist, but the current task request has no memory selection or save fields, and
there are no memory-management API routes or dashboard controls. Setting
`MEMORY_ENABLED=true` does not make the feature usable through the app.
Leave it disabled until the integration and its tests are implemented.

The separate `STORAGE_BACKEND=memory` setting selects ephemeral application
storage; it is not persistent agent memory. Its user store starts empty on each
process start. The PostgreSQL user-management command does not populate it.

## Installation: Windows and PowerShell

These steps use PostgreSQL so that accounts and audit data survive restarts.
Run commands from the repository root unless a step says otherwise. Do not
replace or reinitialise an existing shared database or chain without approval.

### 1. Prerequisites

- Python 3.12 and the Python launcher.
- Node.js and npm; the dashboard Dockerfile uses Node 24.
- Docker Desktop with its engine running for PostgreSQL and optional Besu.
- Ollama with the configured model installed, or a Google Gemini API key.
- Network access for dependency installation and, if selected, Gemini.

### 2. Install backend dependencies

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Only copy the example on a new setup; do not overwrite an existing `.env`.
Keep `.env`, passwords, API keys, private keys, and generated key files private.

### 3. Configure the local services

Edit `.env` and fill in the required values shown below, replacing each
placeholder with your own. The template includes these settings:

```dotenv
POSTGRES_USER=<database-admin>
POSTGRES_PASSWORD=<database-admin-password>
POSTGRES_DB=<database-name>
DATABASE_ADMIN_URL=postgresql://<database-admin>:<database-admin-password>@localhost:5433/<database-name>
LEDGER_APP_PASSWORD=<separate-application-password>
DATABASE_URL=postgresql://ledger_app:<application-password>@localhost:5433/<database-name>
STORAGE_BACKEND=postgres
AUTH_JWT_SECRET=<random-secret-at-least-32-characters>
KEY_STORE_DIR=.keys
KEY_PASSPHRASE=<private-key-passphrase>
CORS_ALLOW_ORIGINS=http://localhost:4200
ANCHOR_BACKEND=none
```

The template's default is `ANCHOR_BACKEND=besu`; change it to `none` for
initial setup without a chain. Generate a unique token secret, for example
with `python -c "import secrets; print(secrets.token_hex(32))"`, and save it
privately in `.env`. URL-encode special characters in database URL credentials.
The default published PostgreSQL port is 5433; adjust the URLs if
`POSTGRES_PORT` is changed. Keep the same key directory and passphrase across
restarts or older signatures may no longer be verifiable.

For Ollama, set `OLLAMA_BASE_URL` and `OLLAMA_MODEL`; start Ollama and make
sure the model is installed (`ollama list`; use `ollama pull llama3:latest`
if that is your configured model and it is not installed). For Gemini, set `GOOGLE_API_KEY`
and `GEMINI_MODEL` in `.env`. `LLM_PROVIDER` selects the server default; the
dashboard can override it for one task. Restart the backend after changes.

### 4. Start PostgreSQL and create an account

```powershell
docker compose up -d postgres
docker compose ps
python -m database.init_db
python -m auth.create_user --username admin --role admin
```

Wait for PostgreSQL to be healthy before initialization. The initialization
command creates or updates the `ledger_app` role and schema permissions; it
changes the configured database. The user command creates or updates an
account and prompts for its password twice (minimum 12 characters). It
requires `DATABASE_ADMIN_URL`. Roles are `viewer`, `operator`, and `admin`.

The memory storage backend has a separate, initially empty in-memory user
store; creating a PostgreSQL user does not populate it. The named
`ledger-viewer`, `ledger-operator`, and `ledger-admin` accounts exist only in
an isolated authentication test fixture and are not application login accounts.

### 5. Start the API

After first-time setup, VS Code users on Windows can start all services at once
with the [workspace task](.vscode/README.md#start-all-services).

First configure and start the separate observer and verifier using the
[observer setup guide](observation/README.md). Without them, model/tool
execution and independent dashboard verification fail closed. For an existing
deployment, retain its existing gateway and observer keys and databases.
Then, in a terminal with the required environment variables:

```powershell
python -m uvicorn backend.app.main:app --reload --port 8080
```

Leave the terminal open. Check `http://127.0.0.1:8080/health`. With
`Secure_AI_Agent_Ledger_DEBUG=true`, interactive API documentation is at
`http://127.0.0.1:8080/docs`. To call a protected route there, first use
`POST /auth/login`, then supply its bearer token through **Authorize**.

### 6. Start the dashboard

In another PowerShell terminal:

```powershell
Set-Location frontend\ledger-dashboard
npm ci
npm start
```

Open `http://localhost:4200`, sign in, select a provider, and run a task.
Model calls can take time. Development requests use the API origin configured
in `src/environments/environment.development.ts`; CORS must allow the exact
dashboard origin. See the [dashboard README](frontend/ledger-dashboard/README.md)
for build and deployment limitations.

### 7. Optional: enable local Besu anchoring

For a **new** local chain only, follow [besu/README.md](besu/README.md), then
start Besu, build and deploy the contract:

```powershell
docker compose up -d besu
python -m blockchain.check
python -m blockchain.build
python -m blockchain.deploy
```

`blockchain.build` downloads a Solidity compiler on first use. Put the
deployed address in `.env` as `ANCHOR_CONTRACT_ADDRESS`, set
`ANCHOR_BACKEND=besu`, and restart the API. A funded development anchor
account and matching configured key are required. If anchoring is disabled or
pending, the dashboard reports that state rather than a successful on-chain
check. Do not regenerate the genesis or node key for an existing chain.

`docker compose down` stops services without removing volumes. Do not use
`docker compose down -v` unless you intend to delete the database and chain.

## Tests and maintenance

```powershell
python -m pytest backend\tests -v
Set-Location frontend\ledger-dashboard
npm test -- --watch=false
npm run build
```

The root `conftest.py` configures isolated in-memory defaults for ordinary
backend tests. PostgreSQL and chain integration tests are opt-in via
`RUN_DB_TESTS=1` and `RUN_CHAIN_TESTS=1`; they can write to the configured
database or chain, so use dedicated test services and explicit approval.

GitHub Actions runs backend tests on Windows and frontend tests plus a
production build on Linux for pushes and pull requests. The CI jobs do not
configure external PostgreSQL, Besu, or model providers, so opt-in integration
tests are skipped; a passing CI run does not verify those services or deploy
the application.

`python -m audit.seal_system` seals pending system authentication receipts;
`python -m audit.sweep` seals and optionally anchors idle workflows. Run
maintenance with the intended persistent database and key configuration;
in-memory stores are not shared across processes. See
[audit/README.md](audit/README.md).

## Folder guides

Each project-owned source/configuration folder has a README with its local file
sequence. Dependency installations, caches, build outputs, generated chain
artifacts, and secret directories are intentionally excluded.

| Area | Guide |
| --- | --- |
| Agent graph and model calls | [agents](agents/README.md), [llm](llm/README.md) |
| API, authentication, and authorization | [backend](backend/README.md), [auth](auth/README.md), [authorization](authorization/README.md) |
| Tool gateway and audit | [gateway](gateway/README.md), [audit](audit/README.md) |
| Persistence and chain | [database](database/README.md), [storage](storage/README.md), [blockchain](blockchain/README.md), [besu](besu/README.md) |
| UI | [frontend](frontend/README.md) |
| Evaluation and tests | [evaluation](evaluation/README.md), [backend tests](backend/tests/README.md), [root tests](tests/README.md) |
| Other project folders | [docs](docs/README.md), [verification](verification/README.md), [editor settings](.vscode/README.md) |

### run locally
1- docker desktop should up and running

<img width="1941" height="1058" alt="image" src="https://github.com/user-attachments/assets/b2f0e78c-52fa-4851-a692-65decc22d2d7" />

2- Open Terminal 1 and run --> python -m uvicorn backend.app.main:app --reload --port 8080
<img width="1596" height="314" alt="image" src="https://github.com/user-attachments/assets/adce6641-5ce0-4de0-9c69-5c817436722b" />

check local swagger up and running 
URL: http://127.0.0.1:8080/docs
<img width="1460" height="803" alt="image" src="https://github.com/user-attachments/assets/a94f9158-316d-4db1-b821-f8ee4f13dc21" />
3- Open Terminal 2 and run --> .\.venv\Scripts\python.exe -m uvicorn observation.service:create_app --factory --host 127.0.0.1 --port 8082 --env-file "$env:LOCALAPPDATA\secure-ai-agent-ledger-observer\observer.env"
<img width="1613" height="376" alt="image" src="https://github.com/user-attachments/assets/3664223a-6391-4e2c-9e05-349a9650a9f0" />
4-Open Terminal 3 and run --> .\.venv\Scripts\python.exe -m uvicorn verification.service:create_app --factory --host 127.0.0.1 --port 8081 --env-file "$env:LOCALAPPDATA\secure-ai-agent-ledger-observer\verifier.env"
<img width="1412" height="272" alt="image" src="https://github.com/user-attachments/assets/4d971d2d-796c-4e21-a736-dfd15ae6a14a" />
5- Open Terminal 4 
  * navigate to frontend then navigate to ledger-dashboard to run frontend application
  * run --> ng build
  * run --> npm start
<img width="889" height="513" alt="image" src="https://github.com/user-attachments/assets/760eef6a-fdbc-4dab-85bc-a5cf3a72ceef" />

local application should up and running in --> http://localhost:4200/

<img width="1310" height="779" alt="image" src="https://github.com/user-attachments/assets/071916b0-d45e-4b0c-b5fa-836a7ae7298c" />

<img width="1543" height="836" alt="image" src="https://github.com/user-attachments/assets/bf5b1000-485d-4885-8532-d443225226e9" />

<img width="1512" height="802" alt="image" src="https://github.com/user-attachments/assets/25ae021b-677e-4e76-8211-2c8bafd3f117" />

<img width="1507" height="886" alt="image" src="https://github.com/user-attachments/assets/bbf1c4bf-9fc7-44b3-a3e8-8de5b1e25bbf" />

<img width="1492" height="807" alt="image" src="https://github.com/user-attachments/assets/165c2876-a43b-46e5-97c0-632711d6cb5a" />

<img width="1528" height="450" alt="image" src="https://github.com/user-attachments/assets/6ba3808d-8880-41bb-9510-2ecfc05c654b" />

### test simulation
# edit receipt
<img width="1507" height="558" alt="image" src="https://github.com/user-attachments/assets/3b674ec8-1ae5-4c6a-9396-a1871ff1b002" />

# delete middle receipt
<img width="1513" height="564" alt="image" src="https://github.com/user-attachments/assets/d0f6eb00-1b19-4c2f-96e0-c59b76d87399" />

# delete newest request
<img width="1519" height="565" alt="image" src="https://github.com/user-attachments/assets/6d79147e-d06f-4ff4-a473-d9e041863120" />


