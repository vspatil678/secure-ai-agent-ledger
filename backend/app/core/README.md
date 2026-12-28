# Backend configuration

[config.py](config.py) defines `Settings`, reads environment variables and the
repository-root `.env`, and exposes the `settings` instance used by the app.
It covers model providers, storage, keys, anchoring, authentication, and CORS.

Setup sequence: copy [../../../.env.example](../../../.env.example) once ->
add the settings described in the [root guide](../../../README.md#3-configure-the-local-services)
-> start [../main.py](../main.py). Restart the backend after changes; never
commit actual credentials.
