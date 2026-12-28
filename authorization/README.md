# Authorization

Delegations define which agent may perform which actions in a workflow.

## File sequence

1. [identity.py](identity.py) loads or creates agent signing keys.
2. [delegation_signing.py](delegation_signing.py) signs or verifies a
   delegation; [crypto.py](crypto.py) provides canonical serialization and
   hashing helpers.
3. [issuance.py](issuance.py) records issuance events.
4. [chain.py](chain.py) validates delegation chains and child issuance;
   [revocation.py](revocation.py) maintains revocation state.
5. [../gateway/secure_gateway.py](../gateway/secure_gateway.py) uses these
   checks before executing a requested tool. It also requires one valid,
   matching issuance receipt for every delegation in the chain.

Key storage configuration is described in the [root guide](../README.md#3-configure-the-local-services).
Never commit private keys.
