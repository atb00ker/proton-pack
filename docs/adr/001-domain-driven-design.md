# ADR-001: Domain-Driven Design and Clean Architecture

## Status

Accepted

## Context

Proton Pack starts from the shared RustInit template so it follows the same architecture as the owner's other Rust projects. Business logic (server selection, rotation, client registration) must stay independent of frameworks (axum) and infrastructure (the Proton API, WireGuard, files on the state volume). Dependencies point inward: adapters depend on the domain, never the reverse.

## Decision

We use the following layers and dependency direction:

```mermaid
flowchart TB
  subgraph apps [Apps - adapters]
    API["apps/api (axum, composition root)"]
    Desktop["apps/desktop (optional Linux client)"]
  end

  subgraph packages [Packages]
    Contracts["packages/contracts - DTOs, OpenAPI"]
    Core["packages/core - entities / services / ports"]
    MW["packages/middleware"]
    Log["packages/logger"]
  end

  Desktop --> Contracts
  Desktop --> Core
  API --> Contracts
  API --> Core
  API --> MW
  API --> Log
  MW --> Core
  MW --> Contracts
  Log --> Core
```

- **`packages/core`**: the domain. Entities enforce invariants; application services orchestrate use cases; *traits* (ports) describe what the domain needs from the outside world. No framework crates.
- **`packages/contracts`**: transport DTOs of the API (serialization, OpenAPI). See [ADR-004](./004-contracts.md).
- **`packages/middleware`, `packages/logger`**: cross-cutting adapters that depend on core's types.
- **`apps/api`**: HTTP adapter and composition root. It parses the environment, wires adapters into services, maps requests to services, and lets middleware translate domain errors to HTTP responses.
- **`apps/desktop`** reads the broker’s contracts, validates signed configurations and applies them to the host when enabled.
- Adapters for the Proton API, WireGuard and the state volume each get a crate under `packages/` that implements a core port.

The rules are enforced by Cargo (a crate only sees what its `Cargo.toml` lists) and by `pnpm boundaries`, which checks that those lists never cross a forbidden edge.

### How to Add a Domain End to End

Suppose you are adding a `Server` domain:

1. **Entity**: `packages/core/src/domains/server/entities.rs`, the type with construction rules and behaviour.
2. **Port**: `packages/core/src/domains/server/ports.rs`, the trait an adapter implements.
3. **Service**: `packages/core/src/domains/server/service.rs`, use cases over `Arc<dyn ServerSource>`.
4. **Domain barrel**: `packages/core/src/domains/server/mod.rs`, then re-export from `packages/core/src/lib.rs`.
5. **Adapter**: a crate under `packages/` that implements the port, listed in `boundaries.config.mjs`.
6. **Contract**: `packages/contracts/src/server.rs` DTOs.
7. **API route**: `apps/api/src/routes/servers.rs` with `#[utoipa::path]` handlers, merged in `routes/mod.rs`; the service is built in the composition root and stored in `AppState`.

## Consequences

### Positive

- Same structure as the other projects built from the template.
- Business logic is unit-testable without the Proton API, WireGuard or an HTTP server.
- Replacing an adapter (a different Proton endpoint, userspace WireGuard) stays inside its crate.

### Negative

- More crates, files, and indirection up front for small features.

### Neutral

- API shapes are defined separately from domain entities and mapped at the boundary.

## References

- [ADR-003: Rust Backend Stack](./003-rust-backend-stack.md)
- [ADR-004: Contracts](./004-contracts.md)
- [Cargo workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html)
