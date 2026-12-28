# Frontend environments

[environment.development.ts](environment.development.ts) points the local
development build to `http://127.0.0.1:8080`. The Angular development
configuration replaces [environment.ts](environment.ts) with it.
`environment.ts` currently contains a placeholder production API origin.

The [API service](../app/services/ledger-api.ts) and
[authentication service](../app/auth/auth.service.ts) use this origin. See
the [dashboard deployment caveat](../../README.md#production-build-caveat)
before making a production build.
