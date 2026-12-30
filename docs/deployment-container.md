# Container Deployment

The [API image](../apps/api/Dockerfile) runs a static Rust server as UID and GID `10001`. The `scratch` image contains only `/server`, a CA bundle and the empty state directory `/var/lib/proton-pack`. It keeps no database: the Proton session, the registered clients and the tunnel key live in files on a volume. The same container (`protonvpn`) serves the router API, runs its own WireGuard tunnel for other containers, or both ([environment](./env.md)).

## Build and Run

Build from the repository root.

```bash
sudo docker build -f apps/api/Dockerfile -t proton-pack .
```

Store the [environment](./env.md) outside the repository, for example in `/etc/proton-pack/protonvpn.env` under the protected directory below, and set `ENVIRONMENT=production`. Rootful Docker reads that file through `sudo`. Publish the HTTP port on the LAN address the router reaches, never on a public interface.

Write a random administrator token to a file only root can read, and mount it read-only. The state volume keeps the session and the clients across restarts; back it up like a password.

```bash
sudo install -d -m 0700 /etc/proton-pack
sudoedit /etc/proton-pack/protonvpn.env
openssl rand -hex 32 | sudo tee /etc/proton-pack/admin-token >/dev/null
sudo docker run -d --name protonvpn --read-only \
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
sudo docker exec -it protonvpn /server login
```

Passwords and codes are never logged or stored. Only the session tokens are kept, in `session.json` with mode `0600`. When Proton ends the session (password change, long idle), `/v1/status` reports `expired` and `/v1/peer` answers `SESSION_EXPIRED`; run the command again. To sign in again without a person, see the `PROTON_*` variables in the [environment](./env.md); they keep the password and TOTP secret on the host.

Signing in again replaces the stored session before asking Proton to end the previous one. If the command reports that Proton did not confirm the previous session ended, the new session is already saved. Check the previous session in your Proton account. To end the stored session without replacing it, run `sudo docker exec protonvpn /server logout`. If Proton does not confirm sign-out, the session file is kept so you can retry.

A new sign-in refreshes the server list and reissues the broker’s WireGuard certificates for the clients and tunnel. Upgrading from a version that did not record the issuing session also requires a one-time renewal.

## Registering a Client

Each router or device gets its own name and token. The client generates its WireGuard key pair and sends only the public key; the private key never leaves it.

```bash
sudo docker exec protonvpn /server clients add router '<wireguard public key>'
```

The answer shows the client token once. The server keeps only its SHA-256 hash. The client then asks `GET /v1/peer` (optionally `?country=CH` and `&avoid=<server name>`, plus the required `nonce` for signed peers) with that token and gets the endpoint, server public key, tunnel address, and DNS. The [OpenWrt package](../apps/openwrt/README.md) requests peers on the router using its token as the HTTP Basic password. The interactive API reference is at `/ui`.

## Removing a Client and Restoring State

`DELETE /v1/clients/<name>` with the administrator token removes the local registration immediately. The client token can no longer request peers from this broker. The response is `204 No Content` with `Proton-Certificate-Status: may-remain-valid`. Proton may still accept the WireGuard key until its last issued certificate expires. The broker requests certificates with a lifetime of one year and sends no revocation request when removing a client.

A state-volume backup can restore old client tokens, a Proton session, and the tunnel's WireGuard key. Restore the volume with the broker stopped and keep the API restricted to trusted administrators during recovery. Remove registrations that should have stayed deleted and sign in again before putting the broker back into service. A restored session or key you believe was exposed needs to be handled at Proton as well.

## Back Up, Update and Restore

Stop the broker for a consistent snapshot. Archive the entire named volume, including the signing
key. The archive contains credentials, so store it in a private directory and preserve file
ownership and modes on restore.

```bash
(
  set -e
  state_volume=$(sudo docker inspect --format \
    '{{range .Mounts}}{{if and (eq .Destination "/var/lib/proton-pack") (eq .Type "volume")}}{{.Name}}{{end}}{{end}}' \
    protonvpn)
  if [ -z "$state_volume" ]; then
    echo 'The server uses a bind mount. Back up the mounted host directory instead.' >&2
    exit 1
  fi
  sudo docker volume inspect "$state_volume" >/dev/null
  backup_dir="$HOME/proton-pack-backups"
  install -d -m 0700 "$backup_dir"
  archive=$(mktemp "$backup_dir/state.XXXXXXXX.tar")
  sudo docker stop --time 120 protonvpn
  trap 'sudo docker start protonvpn >/dev/null' EXIT
  sudo docker run --rm --network none \
    --mount "type=volume,source=$state_volume,target=/state,readonly" \
    alpine:3.23 tar -cpf - -C /state . > "$archive"
  printf 'Backup saved to %s\n' "$archive"
)
```

Update the desktop clients before replacing the broker image. To update a standalone broker,
build the new image, stop the running container, and rename it so it remains available for rollback. Repeat the run command above with the same environment,
secret mount and `protonvpn-state` volume, then verify `/health`. For a Compose deployment, build
the new image and run `sudo docker compose up -d --force-recreate`; use the same persistent state
mount. If your deployment uses a bind mount, archive that directory with the broker stopped and
restore it to a new directory with the ownership it originally had.

For a named-volume restore, choose a fresh name and verify the archive. Keep the old container
stopped and use the fresh volume in the run command in place of `protonvpn-state`.

```bash
(
  set -e
  archive="$HOME/proton-pack-backups/<your-backup-file>.tar"
  restore_volume=protonvpn-restored
  tar -tf "$archive"
  if sudo docker volume inspect "$restore_volume" >/dev/null 2>&1; then
    echo 'Choose a fresh restore volume name.' >&2
    exit 1
  fi
  sudo docker volume create "$restore_volume" >/dev/null
  if ! sudo docker run --rm -i --network none \
    --mount "type=volume,source=$restore_volume,target=/state" \
    alpine:3.23 tar -xpf - -C /state < "$archive"; then
    echo 'Extraction failed. Do not mount the incomplete restore.' >&2
    exit 1
  fi
)
```

Before allowing client traffic, complete the [restore checks above](#removing-a-client-and-restoring-state).

## Tunnel for Other Containers

With `PROTONPACK_TUNNEL=true` the container connects to Proton itself. Containers that use `network_mode: "service:protonvpn"` share its network and go out through the tunnel. The host and other containers keep their own routes. The Compose example runs the tunnel with the router API off. On a rootful Docker host, create a private state directory owned by the tunnel's runtime user before starting it. Give the joined workload a resolver file that sends its DNS through Proton.

```bash
sudo install -d -m 0700 -o root -g root /var/lib/proton-pack-tunnel
printf 'nameserver 10.2.0.1\n' | sudo tee /etc/proton-pack/tunnel-resolv.conf >/dev/null
```

```yaml
services:
  protonvpn:
    container_name: protonvpn
    image: proton-pack
    restart: unless-stopped
    user: "0:0"
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_ADMIN]
    sysctls:
      net.ipv4.conf.all.src_valid_mark: 1
    environment:
      ENVIRONMENT: production
      PROTONPACK_SERVER: "false"
      PROTONPACK_TUNNEL: "true"
      PROTONPACK_COUNTRY: CH
      PROTONPACK_ADMIN_TOKEN_FILE: /run/secrets/admin-token
    volumes:
      - /etc/proton-pack/admin-token:/run/secrets/admin-token:ro
      - /var/lib/proton-pack-tunnel:/var/lib/proton-pack
    ports:
      - "127.0.0.1:3000:3000"

  downloader:
    image: example/downloader
    restart: "no"
    network_mode: "service:protonvpn"
    cap_drop: [NET_RAW]
    volumes:
      - /etc/proton-pack/tunnel-resolv.conf:/etc/resolv.conf:ro
    depends_on:
      protonvpn:
        condition: service_healthy
```

The settings the tunnel needs, and why.

| Setting | Why |
| --- | --- |
| `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, and `user: "0:0"` | The tunnel keeps only the capability needed to configure WireGuard, routes, and the firewall. The private state directory and its files must be owned by the runtime user. Broker-only deployments default to UID `10001` |
| `net.ipv4.conf.all.src_valid_mark: 1` | Lets replies to the tunnel's own marked packets through; the container cannot set it itself |
| `PROTONPACK_CONTROL_DNS` | The broker's own marked DNS queries reach this public resolver over the uplink, including during sign-in or tunnel failure |
| Workload `/etc/resolv.conf` | Joined workloads send DNS to `10.2.0.1` through the tunnel. The output firewall blocks Docker's embedded resolver and direct outbound port 53 traffic |
| `condition: service_healthy` | The health check (`/server health`, built into the image) passes only while handshakes are fresh, so joined containers start once traffic flows through Proton |
| Restart policies | Docker may restart the broker itself. Joined workloads use Compose's health dependency on each startup and have engine-level automatic restart disabled |
| `cap_drop: [NET_RAW]` | Apply this to each joined container to prevent raw Ethernet frames from bypassing the namespace's IP output firewall |

The host needs WireGuard (Linux 5.6 and later include it) and inet nftables support. The interface is `proton0` with the address `10.2.0.2/32`. The output firewall admits IPv4 through the tunnel interface and the networks in `PROTONPACK_LOCAL_NETWORKS`, which keep the published API reachable from the LAN. IPv6 is available only on loopback. WireGuard's marked UDP packets are admitted only for the current peer address and port.

Run `sudo docker exec -it protonvpn /server login` once, as for the router API. The output firewall is installed before the broker opens its listener or contacts Proton. The broker accesses Proton over marked HTTPS on port 443 and authorizes only addresses returned by its resolver. Its control traffic can continue while the tunnel is down. The firewall remains in the network namespace during peer changes and when the broker process exits. After an engine restart, bring joined workloads back with `sudo docker compose up -d` so their health dependency is evaluated again.

Check or switch the tunnel with the administrator token.

```bash
{ printf 'Authorization: Bearer '; sudo cat /etc/proton-pack/admin-token; } |
  curl -s -H @- http://127.0.0.1:3000/v1/tunnel
{ printf 'Authorization: Bearer '; sudo cat /etc/proton-pack/admin-token; } |
  curl -s -X PUT -H @- -H 'Content-Type: application/json' \
    -d '{"country":"DE"}' http://127.0.0.1:3000/v1/tunnel
```

`state` is `connecting`, `up` or `down`; `error` says why the last attempt failed. A country without servers is refused and the tunnel stays where it was. `{"country":null}` picks the best server anywhere. The choice lasts until the container restarts; `PROTONPACK_COUNTRY` sets the startup country.

## Lab Tailnet Exit

A dedicated deployment can set `PROTONPACK_TAILSCALE_EXIT=true` when a trusted rootful
`tailscaled` sidecar shares the network namespace. The underlay allows only its marked IPv4 TCP
and UDP sockets, with direct DNS still blocked. Its IPv4 tailnet replies use `tailscale0`.
Forwarded exit traffic from that device can leave only through the Proton interface.
Point the sidecar's public DNS at `10.2.0.1` through WireGuard before advertising the exit.

Keep this option off for container workloads. Both the broker and a Tailscale sidecar with
`NET_ADMIN` have control of the shared network namespace.

## Health Checks

Probe the server from the host, or run the built-in check in the container. The runtime image has no shell or HTTP client.

| Probe | Path |
| --- | --- |
| Liveness | `GET /health` |
| Readiness (tunnel up, or tunnel off) | `GET /health/ready`, or `sudo docker exec protonvpn /server health` (the image's `HEALTHCHECK`, via a private socket in `STATE_DIR`) |
| Proton session and server list | `GET /v1/status` with a client token |
| Tunnel state and traffic | `GET /v1/tunnel` with the administrator token |

On `SIGTERM` the server stops accepting connections, gives HTTP requests up to 8 seconds to finish, and waits for an active Proton session refresh to finish and save its tokens. Allow additional time before a forced stop when a slow Proton request is in progress.
