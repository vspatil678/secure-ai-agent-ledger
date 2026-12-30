# Documentation directory

Updated 29 December 2026 to describe the current worktree implementation.

- [Final project presentation (PowerPoint)](Secure_AI_Agent_Ledger_Final_Presentation.pptx):
  19 slides covering the project, editable architecture overview, full current
  diagram, G1-G7 controls, validation snapshot, demo plan, and limitations.
  Speaker notes include repository sources and scope qualifications.
- [Architecture and implementation document](Project_Architecture_and_Implementation.docx):
  current components, execution and memory flows, service boundaries, operating
  modes, G1-G7 controls, validation snapshot, and source map. The original
  presentation figure is retained inside the document as a historical comparison.
- [Editable architecture diagram (SVG)](project-architecture-current.svg):
  execution, reviewed persistent memory, and independent evidence/verification.
- [Architecture diagram (PNG)](project-architecture-current.png):
  high-resolution export of the same SVG, also embedded in the Word document.

The diagram distinguishes logical backend components from the separately
running observer and public-key-only verifier. It also distinguishes optional
development checks from `REQUIRE_COMPLETE_EVIDENCE=true`, including witnessed
memory-head confirmation before model use. Persistent memory is opt-in and
account-owned; sharing a role does not share content.

Implemented and tested controls apply to the monitored prototype path. They
do not establish independent administrative ownership, universal poisoning
detection, or production network/consensus certification. The validation
figures in the document are a dated implementation-session snapshot, not a
new live-service assessment.

See the [observer guide](../observation/README.md) and
[verifier guide](../verification/README.md) for configuration and limitations.
The maintained installation sequence is in the
[repository README](../README.md), with module guides beside the code.
