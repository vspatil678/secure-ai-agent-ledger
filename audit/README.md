# Audit

This package records workflow events, seals receipt batches, and assembles
verification findings.

## File sequence

1. [receipts.py](receipts.py) appends and checks signed, linked receipts using
   [storage/](../storage/README.md).
2. [batches.py](batches.py) seals receipts and provides proofs using
   [merkle.py](merkle.py).
3. [verification.py](verification.py) contains public-key-compatible receipt
   and batch checks; [verifier.py](verifier.py) combines them with
   [coverage.py](coverage.py), [memory.py](memory.py), and
   [lifecycle.py](lifecycle.py) checks.
4. [anchor_verify.py](anchor_verify.py) compares available anchors with the
   recorded batches. The API report is assembled in
   [../backend/app/api/routes/audit.py](../backend/app/api/routes/audit.py).
5. [system.py](system.py) records system authentication events.
   [seal_system.py](seal_system.py) seals pending system receipts locally;
   [sweep.py](sweep.py) seals and optionally anchors idle workflows.

From the repository root, `python -m audit.seal_system` or
`python -m audit.sweep --help` runs the maintenance entry points. Use the
intended persistent store and keys. These commands can write persistent
records; do not run them against a shared environment without approval.

The separate [verification service](../verification/README.md) can check a
supplied bundle without importing the application's private-key registry.
