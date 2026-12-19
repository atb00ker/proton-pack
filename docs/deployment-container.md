# Container Deployment

The [API image](../apps/api/Dockerfile) runs a static Rust server as UID and GID `10001`. The `scratch` image contains only `/server` and a CA bundle. It keeps no database. Later releases add the Proton session and WireGuard tunnel to the same container (`protonvpn`); this page grows with them.

## Build and Run

Build from the repository root.

```bash
docker build -f apps/api/Dockerfile -t proton-pack .
```

Store the [environment](./env.md) outside the repository, for example in a protected `/etc/proton-pack/protonvpn.env` file, and set `ENVIRONMENT=production`. Publish the HTTP port on the LAN address the router reaches, never on a public interface.

```bash
docker run -d --name protonvpn --read-only \
  --env-file /etc/proton-pack/protonvpn.env \
  -p 127.0.0.1:3000:3000 proton-pack
curl --fail http://127.0.0.1:3000/health
```

Run the probe once the server logs `api.server.listening`.

## Health Checks

Probe the server from the host. The runtime image has no shell or HTTP client.

| Probe | Path |
| --- | --- |
| Liveness | `GET /health` |

On `SIGTERM` the server stops accepting connections and finishes in-flight requests.
