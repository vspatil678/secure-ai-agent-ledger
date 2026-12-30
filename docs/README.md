# Documentation directory

## Current documentation

- [Architecture and implementation](docs/architecture/README.md): current
  service boundaries, execution flow, storage, and known integration gaps.
- [Developer installation](../README.md#installation-windows-and-powershell):
  prerequisites and the full Windows setup.
- [Workspace tasks](../.vscode/README.md): start an initialized local setup or
  build the dashboard for production.

## Developer quick start

1. Install Python 3.12, Node.js/npm, Docker Desktop, and the selected model
   provider. Follow the [installation guide](../README.md#installation-windows-and-powershell)
   to create the virtual environment and install dependencies.
2. Copy `.env.example` to `.env` only for a new setup; configure the database,
   authentication secret, signing keys, and provider. Never commit secrets.
3. Start PostgreSQL, initialize the intended database, and create real local
   accounts using the commands in the installation guide.
4. Configure the separate observer and verifier using the
   [observer guide](../observation/README.md). Their credentials belong in
   protected service-specific configuration.
5. Start the backend and dashboard as described in the installation guide, or
   use the [VS Code startup task](../.vscode/README.md) once initialized.

The in-memory application store starts with no login users. The
`ledger-viewer`, `ledger-operator`, and `ledger-admin` users are test fixtures
only; they are not provisioned when the application starts. Persistent agent
memory is a different feature and is not currently integrated end to end.

## Historical artifacts

The [Word document](Project_Architecture_and_Implementation.docx),
[presentation](Secure_AI_Agent_Ledger_Final_Presentation.pptx), and
diagrams ([SVG](project-architecture-current.svg), [PNG](project-architecture-current.png))
are historical snapshots, **not current implementation documentation**.
They incorrectly describe a working persistent-memory API and dashboard and
include validation figures that have not been verified against this checkout.
Use the maintained architecture guide above instead; do not use the historical
memory demonstration or G1-G7 results as evidence of current behavior.
