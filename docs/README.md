# Documentation directory

## Current documentation

- [Architecture and implementation](docs/architecture/README.md): current
  service boundaries, execution flow, storage, and known integration gaps.
- [Architecture and implementation document](Project_Architecture_and_Implementation.docx):
  detailed architecture, developer setup, integration gaps, and a dated local
  validation snapshot.
- [Project presentation](Secure_AI_Agent_Ledger_Final_Presentation.pptx):
  editable overview, implementation status, demonstration plan, and
  limitations. Speaker notes provide context and source references.
- [Architecture diagram (SVG)](project-architecture-current.svg) and
  [PNG](project-architecture-current.png): execution, storage status, and
  separate evidence and verification. The PNG is embedded in the document and
  presentation.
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

## Scope and limitations

The Word document, presentation, and diagrams describe the implementation as
assessed on 31 December 2026; they are not proof of the current status of a
running deployment. The older conceptual diagram retained as Figure 2 in the
Word document is explicitly historical. Test counts are dated local results,
not hosted-CI or live-service certification. The grouped evaluation currently
fails because two referenced test modules are missing.
