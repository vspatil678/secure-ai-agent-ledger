# Ledger Dashboard

The Angular application provides login, task execution, workflow inspection,
and verification. See the [repository installation guide](../../README.md)
for backend, database, user, and model setup.

## Run locally

Start the backend on `127.0.0.1:8080`, then from this folder:

```powershell
npm ci
npm start
```

Open `http://localhost:4200`. The development build replaces
`src/environments/environment.ts` with
`src/environments/environment.development.ts`, which points directly to
`http://127.0.0.1:8080`. Configure backend `CORS_ALLOW_ORIGINS` for the
dashboard's exact origin.

```powershell
npm test -- --watch=false
npm run build
```

## File sequence

1. `src/main.ts` bootstraps `app/app.ts` using `app/app.config.ts`.
2. `app/auth/login.ts`, `auth.service.ts`, and `auth.interceptor.ts` handle
   sign-in and authenticated API calls.
3. `app/dashboard/dashboard.html`, `dashboard.ts`, and `dashboard.css` render
   task, workflow, and verification controls.
4. `app/services/ledger-api.ts` calls the backend using types in
   `app/models/models.ts`; `app/utils/` derives presentation data.

See [src/README.md](src/README.md) and its child guides for details.

## Production build caveat

The production `environment.ts` currently contains the placeholder
`https://api.example.com`. `proxy.conf.json` only contains `/agents` and
`/audit` and is not automatically configured by `npm start`; the Nginx
template likewise proxies only those two paths. As currently configured, the
provided production image does not route `/auth` and `/admin` through its
same-origin proxy. Do not assume it is a complete deployment: configure the
actual API origin, CORS or a complete same-origin proxy, HTTPS, and access
controls before deploying. `API_UPSTREAM` configures the Nginx upstream but
does not replace the URL embedded in the Angular build.
