# Architecture

How Proton Pack is built today, for what [IDEA.md](IDEA.md) asks. The engineering choices here and in the [decision records](adr/README.md) are not owner requirements unless a record says so.

## Priorities

1. **No surprise paths.** Traffic meant for the VPN does not quietly go around it.
2. **Secrets stay put.** Account material stays on the container host, private keys on their devices.
3. **Small router.** WireGuard and a shell script, with no Proton sign-in.
4. **Honest state.** Running, connected, routed and failed are told apart.

## Constraints

- The [rules](IDEA.md#rules) and [platforms](IDEA.md#platforms-and-constraints) of the idea.
- One container brokers servers and runs the tunnel ([ADR-005](adr/005-protonvpn-container.md)).
- Layering from [ADR-001](adr/001-domain-driven-design.md), checked by [`boundaries.config.mjs`](../boundaries.config.mjs).
- Proton's protocol is written from its public description, because Proton's clients are GPL-3.0 and this project is MIT.

## Context

| Outside | Relation |
| --- | --- |
| Operator | Runs commands in the container and calls the API with the administrator token |
| Proton API | Unofficial. Sign-in, server list and certificates, only from the container |
| Proton VPN servers | WireGuard endpoints for the tunnel and for routers |
| OpenWrt routers | Call the router API over the LAN and connect to Proton directly |
| Joined containers | Share the container's network namespace |
| ZTNET and `tailscaled` | Optional. The router package keeps tailnet traffic on the Tailscale interface |

The container is not in the path of router traffic.

## Domain Model

| Record | Rules |
| --- | --- |
| Session | One Proton sign-in, logged out, active or expired, kept by refresh tokens |
| Catalog | The servers the account may use; offline, higher-tier, Secure Core and Tor servers are never handed out |
| Client | Name, public key and hashed token, with a certificate that is renewed before it expires |
| Peer | The server, key, address and DNS handed to a client, never one it asked to avoid unless it is the only one |
| Tunnel | The container's key pair, its current peer and its state (connecting, up or down) |

The `vpn` domain owns sessions, catalog, clients and peers. The `tunnel` domain owns the container's tunnel.

## Apps and Packages

| Part | Purpose and reason to exist | May depend on in the workspace |
| --- | --- | --- |
| `apps/api` | The `server` program, composition root, routes, operator commands and upkeep job | All packages |
| `apps/desktop` | Linux host service, WireGuard setup and local CLI | `core`, `contracts`, `state` |
| `apps/openwrt` | Router package in shell, another runtime and toolchain | None |
| `packages/core` | Entities, services and ports | None |
| `packages/contracts` | API shapes and OpenAPI schemas | None |
| `packages/proton` | Keeps the Proton protocol and its libraries out of the core | `core`, `state` |
| `packages/state` | Private files in the state directory | `core` |
| `packages/wireguard` | Keeps netlink, routes and the output firewall out of the core | `core` |
| `packages/middleware` | Headers, errors, request ids, deadlines and request logs | `core`, `contracts` |
| `packages/logger` | Log subscriber | `core` |

The [Linux desktop service](../apps/desktop/README.md) reuses the broker enrollment and signed
peer protocol. It manages a dedicated WireGuard interface, routing table and nftables guard.
The local Unix socket reports whether Proton is enabled and provides connection and country controls.

## Data

There is no database. State is a few private files on one volume, listed with their protection in [server-data.md](server-data.md). The router keeps its key and token in its own configuration.

A backup of the volume carries the Proton session, client token hashes, the tunnel key and the broker’s signing key. Protect the backup like a password and restore the signing key with the client registrations to preserve the identity pinned by devices. Removal and restore are described in the [deployment guide](deployment-container.md#removing-a-client-and-restoring-state).

## Interfaces

- **Router API.** JSON over HTTP on the LAN under `/v1`, with [OpenAPI](openapi.md) and [contracts](adr/004-contracts.md). A client token reads peers, countries and status, and the administrator token manages clients and the tunnel.
- **Signed peers.** The broker signs a peer answer for the router's challenge, and the router verifies it with the key pinned at setup.
- **Operator commands.** `server login`, `logout`, `key`, `health` and `clients add`.
- **Router commands.** The `proton-pack` script ([guide](../apps/openwrt/README.md)).

## Shared Concerns

- **Security.** The [review questions](../.claude/skills/proton-pack-review/SKILL.md) and the [security policy](../SECURITY.md).
- **Privacy.** No traffic log. [server-data.md](server-data.md) says what Proton and the logs see.
- **Logs and errors.** [Structured logging](../.claude/rules/structured-logging.md) and [error messages](../.claude/skills/dotted-error-messages/SKILL.md).
- **Tests.** Rust tests, Bruno API tests, and the router script against fake OpenWrt tools ([commands](../CLAUDE.md#local-checks)).

## Deployment

One static binary in a `scratch` image, run with Docker ([deployment](deployment-container.md)). Router API mode runs unprivileged. Tunnel mode needs `NET_ADMIN`. The OpenWrt package is built with the OpenWrt SDK or copied by hand. The repository has no release workflow.

## Decisions

[ADR-003](adr/003-rust-backend-stack.md) (Rust and axum), [ADR-004](adr/004-contracts.md) (contracts) and [ADR-005](adr/005-protonvpn-container.md) (one container) hold reasons, rejected options and dates. This page did not check versions or vendor status again.

## Risks

- Proton's API is unofficial and can change or refuse the client without notice.
- Sign-in from datacenter or VPN addresses often meets a CAPTCHA.
- Live Proton sign-in and certificates, the tunnel on a real WireGuard host, and the router package and its footprint on a real router still need proof.
