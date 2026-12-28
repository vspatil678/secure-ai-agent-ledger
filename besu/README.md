# Local Besu network

[qbftConfigFile.json](qbftConfigFile.json) describes a single-validator
development network. [genesis.json](genesis.json) is the local genesis file;
`node.key` and chain data are local and must not be committed. The network
and example anchor account are for development, not production.

## New network only

The following generates new network files and replaces `genesis.json`. Do not
run it against an existing or shared network: its data, genesis, and node key
must remain together.

From the repository root, with Docker running:

```powershell
docker run --rm -v "${PWD}\besu:/work" hyperledger/besu:latest operator generate-blockchain-config --config-file=/work/qbftConfigFile.json --to=/work/networkFiles --private-key-file-name=key
Copy-Item besu\networkFiles\genesis.json besu\genesis.json
$key = Get-ChildItem besu\networkFiles\keys -Recurse -Filter key | Select-Object -First 1
Copy-Item $key.FullName besu\node.key
```

Then follow the [optional anchoring setup](../README.md#7-optional-enable-local-besu-anchoring):
start the Besu Compose service -> check the funded development account ->
build and deploy [../blockchain/contracts/AuditAnchor.sol](../blockchain/contracts/AuditAnchor.sol)
-> configure its address and restart the API.
