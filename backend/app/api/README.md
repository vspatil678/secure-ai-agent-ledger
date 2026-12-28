# API package

[../main.py](../main.py) registers the route modules in
[routes/](routes/README.md). Requests then pass through authentication/role
dependencies and the relevant service modules. The main protected areas are
agent execution, audit inspection, and administrator revocation.
