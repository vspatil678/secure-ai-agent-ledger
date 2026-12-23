# secure-ai-agent-ledger
Secure blockchain-based audit and authorization system for AI agents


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