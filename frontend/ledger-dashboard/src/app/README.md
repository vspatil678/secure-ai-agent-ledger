# Angular application

[app.config.ts](app.config.ts) configures HTTP and the authentication
interceptor. [app.ts](app.ts) selects [login](auth/README.md) or
[dashboard](dashboard/README.md) based on authentication state.

Dashboard actions use [services/](services/README.md), data types from
[models/](models/README.md), and presentation helpers in
[utils/](utils/README.md). See the [root workflow](../../../../README.md#execution-flow)
for the backend sequence.
