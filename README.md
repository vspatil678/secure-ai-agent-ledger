# secure-ai-agent-ledger
Secure blockchain-based audit and authorization system for AI agents

## Local setup (Windows / PowerShell)

**Prerequisites:** Python 3.12, Docker Desktop, and Ollama (or a Gemini API key).
Run these commands from the repository root.

1. **Environment:** create and activate a virtual environment, then install dependencies:
   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r backend/requirements.txt
   ```
2. **Configuration:** copy `.env.example` to `.env` and fill in the values:
   ```powershell
   Copy-Item .env.example .env
   ```
   Never commit `.env`. Select Ollama or Gemini and configure the corresponding
   model or API key. The dashboard can select Ollama or Gemini for each task;
   "Server default" uses `LLM_PROVIDER`. Configure `OLLAMA_MODEL` and
   `GEMINI_MODEL` on the server, and set `GOOGLE_API_KEY` before using Gemini.
   Cloud models receive the prompt and agent-generated content. For PostgreSQL, also set `POSTGRES_USER`,
   `POSTGRES_PASSWORD`, `POSTGRES_DB`, `DATABASE_ADMIN_URL`,
   `LEDGER_APP_PASSWORD`, `DATABASE_URL`, and `STORAGE_BACKEND=postgres`.
   The template may not list all of these. `DATABASE_ADMIN_URL` must connect
   with the PostgreSQL administrator credentials; `DATABASE_URL` must connect
   as `ledger_app` with `LEDGER_APP_PASSWORD`. From the host, use port 5433
   unless `POSTGRES_PORT` is changed. Set `KEY_STORE_DIR=.keys` to persist
   signing keys.
3. **Besu network files:** the node key is not committed. For a fresh network,
   generate it once:
   ```powershell
   docker run --rm -v "${PWD}\besu:/work" hyperledger/besu:latest operator generate-blockchain-config --config-file=/work/qbftConfigFile.json --to=/work/networkFiles --private-key-file-name=key
   Copy-Item besu\networkFiles\genesis.json besu\genesis.json
   $k = Get-ChildItem besu\networkFiles\keys -Recurse -Filter key | Select-Object -First 1
   Copy-Item $k.FullName besu\node.key
   ```
   Keep the generated node key, genesis file, and Besu volume together. Do not
   regenerate them for an existing network: the new validator and genesis will
   not match its stored chain.
4. **Start services:** run `docker compose up -d` to start PostgreSQL and Besu.
   Check `docker compose ps` and wait for PostgreSQL to be healthy.
5. **Initialise:** run `python -m database.init_db`, then
   `python -m blockchain.build` and `python -m blockchain.deploy`. Put the
   printed address in `.env` as `ANCHOR_CONTRACT_ADDRESS`.
6. **Run the API:** run
   `python -m uvicorn backend.app.main:app --reload --port 8080`, then open
   http://127.0.0.1:8080/docs.
7. **Tests:** run `python -m pytest backend/tests -v`. Database and chain tests
   are opt-in. Set `$env:RUN_DB_TESTS = "1"` and/or
   `$env:RUN_CHAIN_TESTS = "1"` before running pytest to include them.

**Notes**
- `docker compose down -v` deletes the database and local chain volumes,
  including all on-chain anchors. Use `docker compose down` to stop safely.
- Besu uses a single-validator development chain and a public dev anchor key.
  Use them for local development only.

# how to start server and run API's
** double click on Docker Desktop ** - check Engine running status in left down.
Ex: Start the server and call POST /agents/execute. Copy the workflow_id.
1. Check that the dependencies are running

cd C:\Capstone_Implementation\secure-ai-agent-ledger
.\.venv\Scripts\Activate.ps1
docker compose up -d
docker compose ps

ledger-postgres should show healthy. If you haven't run it yet, initialise the database once: python -m database.init_db
Ollama must also be running. Check it with ollama list.

2. Start the server
python -m uvicorn backend.app.main:app --reload --port 8080

You should see Uvicorn running on http://127.0.0.1:8080. Leave this terminal open, because closing it stops the server. Open a second terminal for any other commands.
http://127.0.0.1:8080/ - it will return not found 
http://127.0.0.1:8080/health - should be healthy
http://127.0.0.1:8080/docs - use this for swagger 

3. Call the endpoint and copy the workflow_id
Open http://127.0.0.1:8080/docs in your browser.
Expand POST /agents/execute and click Try it out.
Use this request body:
{
  "prompt": "Explain why blockchain is useful for AI agent audit logging."
}

Click Execute. It takes a while, because each request makes 3 LLM calls.
In the response body, copy the workflow_id value, which is a UUID.

4. Verify persistence across a restart

For restart persistence, configure `STORAGE_BACKEND=postgres`, `DATABASE_URL`,
and `KEY_STORE_DIR` in `.env`. Keep the same database, key directory, and key
passphrase across restarts. Stop the server with Ctrl+C, start it again, and
call `GET /audit/{workflow_id}/verify` and `GET /audit/{workflow_id}/proof/3`.
The verification should report `valid: true` and the proof `verified: true`.
The `.keys` directory is ignored by Git; do not commit its private keys.

Receipts previously stored only in memory cannot be recovered after that
server stops. Run a new workflow to test persistence.

To seal pending system authentication receipts, run `python -m audit.seal_system`
using the same persistent storage and signing-key configuration as the server.
In-memory storage is not shared between processes. Repeated calls without new
receipts do nothing. This command seals batches locally; it does not anchor them
on-chain.