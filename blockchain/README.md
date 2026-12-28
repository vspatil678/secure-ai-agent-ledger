# Blockchain anchoring

The application can anchor sealed batch commitments on Besu. Anchoring is
optional and reports a disabled or pending state when it is not completed.

## File sequence

1. [build.py](build.py) compiles [contracts/AuditAnchor.sol](contracts/AuditAnchor.sol)
   into a generated artifact; it downloads a compiler on first use.
2. [deploy.py](deploy.py) uses [besu_client.py](besu_client.py) to deploy the
   contract and print its address. [check.py](check.py) checks connectivity,
   account balance, and an optional configured contract.
3. [anchor_client.py](anchor_client.py) chooses an anchor client;
   [anchoring.py](anchoring.py) submits pending batch anchors and reads them.
4. [../audit/anchor_verify.py](../audit/anchor_verify.py) uses fetched anchors
   in verification reports.

Deployment and anchoring write to the configured chain. See the
[Besu guide](../besu/README.md) and use only an authorized development network.
Generated `artifacts/` files are build outputs, not source documentation.
