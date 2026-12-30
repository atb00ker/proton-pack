---
name: architecture
description: DDD layer boundaries and dependency direction for this workspace. Use when adding crates or packages, wiring dependencies across layers, reviewing architecture, or unsure where code belongs (core vs contracts vs middleware vs apps).
paths:
  - "packages/**"
  - "apps/**"
---

# Architecture

## When to Use

- Adding or moving code between crates
- Reviewing dependency direction or boundaries
- Unsure whether logic belongs in core, contracts, middleware, or an app

Dependencies point inward: adapters depend on the domain, never the reverse. See [docs/adr/001-domain-driven-design.md](../../../docs/adr/001-domain-driven-design.md).

## Layers

| Crate / package | Contains | Must NOT depend on |
| --- | --- | --- |
| `packages/core` (`proton-pack-core`) | Entities, services, ports, `DomainError`, shared types | `axum`, `utoipa`, `tower*`, `hyper`, contracts, middleware, logger, apps |
| `packages/contracts` (`proton-pack-contracts`) | Request/response DTOs, OpenAPI schemas | core, apps, middleware, `axum` |
| `packages/middleware` (`proton-pack-middleware`) | Security headers, error handler, request id, request logger, panic handler, `JsonBody`, `PathParams`, `QueryParams` | apps |
| `packages/logger` (`proton-pack-logger`) | tracing subscriber setup | apps, contracts, middleware, `axum` |
| `packages/proton` (`proton-pack-proton`) | Proton API client, implements `VpnProvider` | apps, contracts, middleware, logger, `axum`, `utoipa` |
| `packages/state` (`proton-pack-state`) | Files in the state directory, implements `ClientStore` and `TunnelKeyStore` | apps, contracts, middleware, logger, proton, wireguard, `axum`, `utoipa` |
| `packages/wireguard` (`proton-pack-wireguard`) | WireGuard interface and routes over netlink, implements `TunnelDriver` | apps, contracts, middleware, logger, proton, state, `axum`, `utoipa` |
| `apps/desktop` (`proton-pack-desktop`) | Optional Linux client for signed broker configurations | `apps/api`, `apps/openwrt` |
| `apps/api` (`proton-pack-api`) | Composition root, env parsing, OpenAPI routes, entrypoint | (may use every crate above) |

Adapters that talk to the outside world (the Proton API, WireGuard, files in the state volume) get their own crate under `packages/` that implements a core port, and are wired in the composition root.

`boundaries.config.mjs` encodes these rules; `pnpm boundaries` checks them against `cargo metadata`. Read each rule's `comment` when unsure.

Before you add a dependency to core or a domain crate, read [domain-driven design](../code-quality/ARCHITECTURE.md). `pnpm boundaries` refuses any crate that is missing from the `only` list of its `approved-only` rule, and the owner approves additions.

## Logging Port

Infrastructure crates use `tracing` for operational logs. Only `proton-pack-logger` installs a subscriber. Core returns domain errors and has no logging dependency.

## Error Handling

```rust
// BAD: build an HTTP response in a handler for a domain failure
return (StatusCode::NOT_FOUND, Json(json!({ "error": "Not found" }))).into_response();

// GOOD: fail in the service; HttpError maps DomainError to status + body
return Err(DomainError::not_found("Widget", id.to_string()));
```

Infrastructure failures use `DomainError::internal("<dotted.key>", error)` and become `500` with a generic message. HTTP envelopes: `/api-response-patterns`. Log keys: `structured-logging` rule.

## Composition Root

`apps/api/src/helpers/bootstrap.rs` (`ApiContext::create`) parses config, installs the logger, and calls `create_app`. Services and adapters are built there or in `create_app`, stored in `AppState`, and read by handlers via `State<AppState>`. Route handlers never construct adapters.

## Verification

```bash
pnpm boundaries
```
