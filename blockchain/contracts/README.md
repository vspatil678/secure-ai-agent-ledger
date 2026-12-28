# Anchor contract

[AuditAnchor.sol](AuditAnchor.sol) is the Solidity contract used for batch
commitments. The development sequence is
[../build.py](../build.py) -> generated contract artifact ->
[../deploy.py](../deploy.py) -> [../besu_client.py](../besu_client.py) for
runtime anchoring and reads. See [../README.md](../README.md) before deploying.
