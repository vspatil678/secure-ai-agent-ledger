# Dashboard authentication

1. [login.ts](login.ts) renders the sign-in form and calls
   [auth.service.ts](auth.service.ts).
2. The service calls the backend login route, holds the token in memory, and
   exposes username, role, and permission signals.
3. [auth.interceptor.ts](auth.interceptor.ts) adds the token only to requests
   for the configured API origin and signs out on an API 401.
4. [../app.ts](../app.ts) displays the dashboard when authenticated.

[auth.spec.ts](auth.spec.ts) tests authentication and interceptor behavior.
