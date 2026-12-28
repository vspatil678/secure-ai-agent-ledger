# API routes

- [health.py](health.py): `GET /health`.
- [auth.py](auth.py): `POST /auth/login` and `GET /auth/me`.
- [agents.py](agents.py): `POST /agents/execute`; requires an operator or
  admin, writes workflow lifecycle receipts, runs the agent graph, and seals
  and optionally anchors batches.
- [audit.py](audit.py): receipt, batch, verification, proof, and
  supplied-bundle verification endpoints. Requires viewer access; system
  chains are restricted to admins.
- [admin.py](admin.py): administrator delegation revocation.

Flow: [../../main.py](../../main.py) registers these routers ->
[../../../app/core/config.py](../../core/config.py) and authentication
dependencies supply configuration and access checks -> the route invokes its
service modules. See the [root workflow](../../../../README.md#execution-flow).
