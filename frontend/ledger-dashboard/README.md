# Ledger Dashboard

## Local development

Start the backend on `127.0.0.1:8080`, then run:

```powershell
npm ci
npm start
```

Open http://localhost:4200. Angular's development server uses
`proxy.conf.json` to forward `/agents` and `/audit` requests to the backend.

Run the unit tests and production build with:

```powershell
npm test -- --watch=false
npm run build
```

## Cloud hosting

`proxy.conf.json` is only used by the Angular development server; it is not
included in a production build. The provided Dockerfile builds the dashboard
and serves it with Nginx, which forwards `/agents` and `/audit` to the backend.
The browser uses the same origin for the dashboard and API, so no CORS
configuration is needed.

Build from this directory:

```powershell
docker build -t ledger-dashboard .
```

Deploy that image to a container host and expose container port 80. Set
`API_UPSTREAM` to the backend's privately reachable origin, for example
`http://backend:8080`, without a trailing slash or path. The default assumes a
service named `backend` on the same container network. The backend must be
deployed separately and reachable from the dashboard container. The proxy
allows 600 seconds for long-running API requests. Use a stable backend address;
Nginx resolves its hostname at startup, so restart the dashboard container if
that address changes.

Configure HTTPS and access controls at your cloud ingress. The local
development chain, credentials, and services are not a production deployment.
