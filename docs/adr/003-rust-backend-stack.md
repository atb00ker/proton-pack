# ADR-003: Rust Backend Stack

## Status

Accepted

## Context

The container that holds the Proton session and serves the router API runs unattended on a home server. It should be small, start fast and share tooling with the owner's other Rust projects built from RustInit.

## Decision

| Concern | Choice |
| --- | --- |
| HTTP framework | axum on Tokio |
| Middleware | axum `from_fn` middleware |
| OpenAPI | `utoipa` + `utoipa-axum`; Swagger UI page loads assets from a CDN |
| State | Files on a mounted volume (no database) |
| Logging | `tracing` facade + `tracing-subscriber` (readable locally, JSON elsewhere) |
| Errors | `DomainError` enum (`thiserror`) mapped by `HttpError` |
| Config | Small env parser that collects every invalid variable |
| Contracts | Rust DTOs ([ADR-004](./004-contracts.md)) |
| Tests | `cargo test` (colocated `#[cfg(test)]` modules), Bruno for HTTP |
| Lint / format | rustfmt + Clippy (`-D warnings`) for Rust; Biome and markdownlint for the rest |
| Boundaries | `boundaries.config.mjs` checked against `cargo metadata` |

Further choices:

- The [container](../deployment-container.md) runs a static server as a non-root user in `scratch`.
- **Request context** (request id) uses a Tokio task-local, so error bodies and log lines carry the id without threading it through handlers.
- **Workspace lints** forbid `unsafe` and deny `println!`, `eprintln!`, and `dbg!` so all output goes through the logger.

## Consequences

### Positive

- Same layering, commands, and AI rules as the other RustInit projects.
- No database to run or back up.

### Negative

- Two toolchains (Cargo and pnpm for Biome, markdownlint, Bruno and the boundaries script).

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| PostgreSQL like the template | A session file and a few client records do not justify a database next to a VPN container |
| `utoipa-swagger-ui` | Downloads Swagger UI during the build, which breaks offline and locked-down builds |

## References

- [ADR-001: Domain-Driven Design](./001-domain-driven-design.md)
- [axum](https://docs.rs/axum), [utoipa](https://docs.rs/utoipa), [tracing](https://docs.rs/tracing)
