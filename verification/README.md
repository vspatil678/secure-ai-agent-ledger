# Independent evidence verifier

`service.py` runs a separate, public-key-only verifier for supplied receipt
and batch bundles. It does not import the application's private-key registry
or need access to its signing keys. It checks signatures, receipt links,
delegation issuance coverage, lifecycle, batch sequences and Merkle roots.

When configured, the verifier independently retrieves signed observer
records, checks them against gateway receipts, and reads batch anchors from
Besu using a read-only client. It reports whether each check ran. With pinned
agent public keys, it verifies recorded signed delegations, parent links,
scope, expiry, recorded revocation and the pre-execution decision. New
issuance receipts contain the full signed delegation, including its task,
not just its hash; protect audit access accordingly.
Historical hash-only issuances cannot be reconstructed and are reported as
`partial`; missing configuration reports `not_checked`. Missing signer keys
also make the check partial. Check findings as well as the coverage status.
Revocations that were not recorded are invisible, and a revocation concurrent
with an in-flight authorization may not be reflected in the decision.
Caller-supplied evidence can omit an unsealed tail that has no observer record.
`claimed_sealed_through` comes from supplied batches, not an external
commitment; `no_findings` alone is not proof of complete evidence.

The verifier also reports signed `memory_guard_blocked` receipts. Because
handoff text is not stored in these receipts, the verifier cannot independently
rerun the suspicious-instruction scan or judge the text's accuracy.

## Local development

Use the backend virtual environment. The gateway must already have a
persistent signing key; do not generate or replace its key to start the
verifier.

1. If the existing gateway key is encrypted, make its passphrase available
   locally in `VERIFIER_EXPORT_KEY_PASSPHRASE` using an appropriate secret
   mechanism. The exporter only reads the specified existing key and prints
   its public key:

   ```powershell
   $env:VERIFIER_GATEWAY_PUBLIC_KEY = & .\.venv\Scripts\python.exe -m verification.export_public_key --key .keys\gateway.key
   ```

   On a new installation only, after configuring `KEY_STORE_DIR` and
   `KEY_PASSPHRASE`, `python -c "import audit.receipts"` initializes the
   gateway key if it does not already exist. Never replace an existing key.
   Use the actual configured gateway key path. Transfer and pin this public
   key through a trusted channel; a substituted key invalidates the
   independence of verification. Remove the export passphrase from the
   process environment when it is no longer needed.

2. Set `VERIFIER_API_TOKEN` to a separate, random secret of at least 32 ASCII
   characters. For a local-only session it can be generated without printing:

   ```powershell
   $env:VERIFIER_API_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

   Share the token securely with authorized verifier clients. Never commit it
   or place it in an example file.

3. Pin the existing root and every delegation signer public key in the
   verifier, through a trusted channel. For example, with the appropriate
   private-key passphrase already provided to the exporter:

   ```powershell
   $root = & .\.venv\Scripts\python.exe -m verification.export_public_key --key .keys\root-agent.key
   $research = & .\.venv\Scripts\python.exe -m verification.export_public_key --key .keys\research-agent.key
   $env:VERIFIER_AGENT_PUBLIC_KEYS = @{ 'root-agent' = $root; 'research-agent' = $research } | ConvertTo-Json -Compress
   ```

   Use the configured key paths, not replacement keys; include any additional
   agents that sign delegations. Key rotation and historical key pinning
   require an independently managed trust policy; the current mapping holds
   one public key per agent.

4. Configure and start the observer and verifier as described in the
   [observer guide](../observation/README.md). Set
   `VERIFIER_OBSERVER_URL`, `VERIFIER_OBSERVER_READ_TOKEN`, and
   `VERIFIER_OBSERVER_PUBLIC_KEY`; the backend requires the observer check to
   have run and returns 503 when independent verification is unavailable.
   To independently check a Besu chain, also set both
   `VERIFIER_BESU_RPC_URL` and `VERIFIER_ANCHOR_CONTRACT_ADDRESS`.
   If either is missing, the service refuses to start; when both are omitted
   it reports `anchor_status: not_checked`.

   Start the service in its own terminal:

   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn verification.service:create_app --factory --host 127.0.0.1 --port 8081
   ```

   `GET /health` reports readiness. `POST /verify` requires the
   `Authorization: Bearer <VERIFIER_API_TOKEN>` header and a JSON object with
   `workflow_id`, `receipts`, and `batches`. An authorized backend viewer can
   retrieve the two arrays from `/audit/{workflow_id}/receipts` and
   `/audit/{workflow_id}/batches`. Bundles are limited to 5,000 receipts and
   5,000 batches.

The backend combines its local report with the independent verifier's
findings. Separate local processes are not separate security owners.
Before Azure deployment, use separately controlled infrastructure, protected
credentials and authenticated encrypted transport; loopback HTTP and a shared
bearer token are only for local development.
