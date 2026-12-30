# Environment Variables

`make setup` copies `apps/api/.env.sample` to `apps/api/.env.local` when the target is missing.

Rust binaries read the process environment only. `scripts/with-env.sh <file> <command>` loads a file first (variables already set in the shell win), which is how `make dev` and `bash scripts/test-bruno.sh` use `apps/api/.env.local`.

Invalid or missing variables stop the process with a dotted key and every offending name, for example `api.config.env.invalid ENVIRONMENT, PORT`.
Unknown `PROTONPACK_*` or `PROTON_*` settings also stop startup. Docker and Kubernetes service discovery variables for a service named `protonpack` are ignored.

## API (`apps/api/.env.local`)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ENVIRONMENT` | Yes | none | `local`, `development`, `staging`, or `production` |
| `HOST` | No | `127.0.0.1` | Bind address (`0.0.0.0` in containers) |
| `PORT` | No | `3000` | HTTP port |
| `LOG_LEVEL` | No | `info` | `debug`, `info`, `warn`, or `error` |

## Router API and Session

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PROTONPACK_SERVER` | No | `true` | Serve the router API (`/v1/clients`, `/v1/peer`, `/v1/countries`, `/v1/status`) |
| `STATE_DIR` | No | `/var/lib/proton-pack` | Writable volume for the [private state files](./server-data.md), including the broker’s `peer-signing.key` (mode `0600`) |
| `PROTONPACK_ADMIN_TOKEN_FILE` | Yes | none | File holding the administrator token of at least 32 characters that registers and removes clients |
| `REFRESH_MINUTES` | No | `15` | How often the server list is reloaded and certificates that expire within 30 days are renewed |
| `PROTON_API_URL` | No | `https://vpn-api.proton.me` | Proton API base URL. Staging and production require HTTPS except at a literal loopback address |
| `PROTON_APP_VERSION` | No | `linux-vpn-gui@6.3.0+x86-64` | `x-pm-appversion` sent to Proton |
| `PROTON_USER_AGENT` | No | `ProtonVPN/6.3.0 (Linux; ubuntu/26.04)` | `User-Agent` sent to Proton |
| `PROTON_USERNAME` | No | none | Account name for signing in again without a person |
| `PROTON_PASSWORD_FILE` | No | none | File holding the account password |
| `PROTON_TOTP_SECRET_FILE` | No | none | File holding the base32 TOTP secret of the account's authenticator |

## Tunnel

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PROTONPACK_TUNNEL` | No | `false` | Run the container's own WireGuard tunnel; containers that join its network go out through Proton |
| `PROTONPACK_COUNTRY` | No | none | Two-letter country code at startup; the best server anywhere when unset. `PUT /v1/tunnel` changes it until the next restart |
| `PROTONPACK_LOCAL_NETWORKS` | No | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` | IPv4 networks that keep reaching the container directly, so the LAN can still call the published API; everything else goes through the tunnel |
| `PROTONPACK_ALLOW_PUBLIC_LOCAL_NETWORKS` | No | `false` | Explicitly allow nonlocal prefixes in `PROTONPACK_LOCAL_NETWORKS`. Traffic to those prefixes goes directly outside the tunnel |
| `PROTONPACK_CONTROL_DNS` | No | `9.9.9.9` | Direct IPv4 resolver for the broker's Proton API when the tunnel is enabled. Joined workloads use Proton's tunnel resolver instead |
| `PROTONPACK_TAILSCALE_EXIT` | No | `false` | Enable the scoped Tailscale sidecar policy for an IPv4 lab exit that shares this tunnel's network namespace |

Turning both `PROTONPACK_SERVER` and `PROTONPACK_TUNNEL` off stops the process with `api.config.nothing-to-run`. The Proton session runs whenever either is on. The tunnel keeps its key pair in `tunnel.json` in `STATE_DIR` (mode `0600`).
Use `true` or `false` for `PROTONPACK_TUNNEL` when setting it explicitly. Set `PROTONPACK_COUNTRY` and `PROTONPACK_LOCAL_NETWORKS` only when the tunnel is enabled. The startup log reports both modes, and `server health` prints the configured tunnel mode before checking readiness.
By default, each local network must fit within an RFC 1918 private range, IPv4 link-local space, or `100.64.0.0/10`. With the public-network override, specify only the prefixes you intend to route directly. A `/0` exception is always refused.

## Proton Sign-In

Set all three `PROTON_*` sign-in variables or none. Without them, an expired session waits for `server login`. They put the account password and second factor on the host, so prefer the interactive login unless the session keeps expiring.

The Proton API is unofficial. The client identity defaults to the official Linux client's strings; change `PROTON_APP_VERSION` and `PROTON_USER_AGENT` when Proton refuses an old version.

`/`, `/health`, `/health/ready`, `/doc` and `/ui` are public. `/v1/*` needs a bearer token: the administrator token for `/v1/clients` and `/v1/tunnel`, a client token for the rest. Only the parts that are on are served and documented.
