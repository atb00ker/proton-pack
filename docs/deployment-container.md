# Container Deployment

The [API image](../apps/api/Dockerfile) runs a static Rust server as UID and GID `10001`. The `scratch` image contains only `/server`, a CA bundle and the empty state directory `/var/lib/proton-pack`. It keeps no database: the Proton session and the registered clients live in files on a volume. A later release adds the WireGuard tunnel to the same container (`protonvpn`); this page grows with it.

## Build and Run

Build from the repository root.

```bash
docker build -f apps/api/Dockerfile -t proton-pack .
```

Store the [environment](./env.md) outside the repository, for example in a protected `/etc/proton-pack/protonvpn.env` file, and set `ENVIRONMENT=production`. Publish the HTTP port on the LAN address the router reaches, never on a public interface.

Write a random administrator token to a file only root can read, and mount it read-only. The state volume keeps the session and the clients across restarts; back it up like a password.

```bash
sudo install -d -m 0700 /etc/proton-pack
openssl rand -hex 32 | sudo tee /etc/proton-pack/admin-token >/dev/null
docker run -d --name protonvpn --read-only \
  --env-file /etc/proton-pack/protonvpn.env \
  -e PROTONPACK_ADMIN_TOKEN_FILE=/run/secrets/admin-token \
  -v /etc/proton-pack/admin-token:/run/secrets/admin-token:ro \
  -v protonvpn-state:/var/lib/proton-pack \
  -p 192.168.1.2:3000:3000 proton-pack
curl --fail http://192.168.1.2:3000/health
```

The `0700` directory keeps the token from other host users; the file itself stays world-readable (`0644`) so UID `10001` can read the mount inside the container. Run the probe once the server logs `api.server.listening`.

## First Sign-In

Sign in once, interactively. The command asks for the account name, the password and, when the account has one, the second-factor code, then writes the session to the state volume. The running server picks it up on its next request; nothing restarts.

```bash
docker exec -it protonvpn /server login
```

Passwords and codes are never logged or stored. Only the session tokens are kept, in `session.json` with mode `0600`. When Proton ends the session (password change, long idle), `/v1/status` reports `expired` and `/v1/peer` answers `SESSION_EXPIRED`; run the command again. To sign in again without a person, see the `PROTON_*` variables in the [environment](./env.md); they keep the password and TOTP secret on the host.

## Registering a Client

Each router or device gets its own name and token. The client generates its WireGuard key pair and sends only the public key; the private key never leaves it.

```bash
curl --fail -X POST http://192.168.1.2:3000/v1/clients \
  -H "Authorization: Bearer $(sudo cat /etc/proton-pack/admin-token)" \
  -H 'Content-Type: application/json' \
  -d '{"name":"router","publicKey":"<wireguard public key>"}'
```

The answer shows the client token once; the server keeps only its SHA-256 hash. The client then asks `GET /v1/peer` (optionally `?country=CH` and `&avoid=<server name>`) with that token and gets the endpoint, the server public key, its tunnel address and DNS. `DELETE /v1/clients/<name>` with the administrator token revokes a client. The interactive API reference is at `/ui`.

## Health Checks

Probe the server from the host. The runtime image has no shell or HTTP client.

| Probe | Path |
| --- | --- |
| Liveness | `GET /health` |
| Proton session and server list | `GET /v1/status` with a client token |

On `SIGTERM` the server stops accepting connections and finishes in-flight requests.
