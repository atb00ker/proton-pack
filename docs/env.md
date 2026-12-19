# Environment Variables

`make setup` copies `apps/api/.env.sample` to `apps/api/.env.local` when the target is missing.

Rust binaries read the process environment only. `scripts/with-env.sh <file> <command>` loads a file first (variables already set in the shell win), which is how `make dev` and `make test-bruno` use `apps/api/.env.local`.

Invalid or missing variables stop the process with a dotted key and every offending name, for example `api.config.env.invalid ENVIRONMENT, PORT`.

## API (`apps/api/.env.local`)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ENVIRONMENT` | Yes | none | `local`, `development`, `staging`, or `production` |
| `HOST` | No | `127.0.0.1` | Bind address (`0.0.0.0` in containers) |
| `PORT` | No | `3000` | HTTP port |
| `LOG_LEVEL` | No | `info` | `debug`, `info`, `warn`, or `error` |

## Router API

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PROTONPACK_SERVER` | No | `true` | Serve the router API. Turning everything off stops the process with `api.config.nothing-to-run` |
| `STATE_DIR` | No | `/var/lib/proton-pack` | Writable directory for `session.json` and `clients.json` (mode `0600`); a volume in containers |
| `PROTONPACK_ADMIN_TOKEN_FILE` | With the server | none | File holding the administrator token that registers and removes clients |
| `REFRESH_MINUTES` | No | `15` | How often the server list is reloaded and certificates that expire within 30 days are renewed |
| `PROTON_API_URL` | No | `https://vpn-api.proton.me` | Proton API base URL |
| `PROTON_APP_VERSION` | No | `linux-vpn-gui@6.3.0+x86-64` | `x-pm-appversion` sent to Proton |
| `PROTON_USER_AGENT` | No | `ProtonVPN/6.3.0 (Linux; ubuntu/26.04)` | `User-Agent` sent to Proton |
| `PROTON_USERNAME` | No | none | Account name for signing in again without a person |
| `PROTON_PASSWORD_FILE` | No | none | File holding the account password |
| `PROTON_TOTP_SECRET_FILE` | No | none | File holding the base32 TOTP secret of the account's authenticator |

Set all three `PROTON_*` sign-in variables or none. Without them, an expired session waits for `server login`. They put the account password and second factor on the host, so prefer the interactive login unless the session keeps expiring.

The Proton API is unofficial. The client identity defaults to the official Linux client's strings; change `PROTON_APP_VERSION` and `PROTON_USER_AGENT` when Proton refuses an old version.

`/`, `/health`, `/doc` and `/ui` are public. `/v1/*` needs a bearer token: the administrator token for `/v1/clients`, a client token for the rest.
