# ADR-004: Contracts

## Status

Accepted

## Context

The API's clients are the OpenWrt router script and operators with `curl`, not a web app. The shared template generates TypeScript bindings and Zod schemas for a web client; with no TypeScript consumer they would be unused code.

## Decision

- **Rust DTOs are the source of truth.** `packages/contracts` holds request and response structs with `serde` (camelCase on the wire) and `utoipa::ToSchema` (OpenAPI at `/doc`).
- **No TypeScript bindings.** The template's ts-rs export and Zod schemas are left out until a TypeScript client exists.
- **Shell-friendly shapes.** The router reads responses with `jsonfilter`, so keep fields flat, stable and documented in OpenAPI.
- API handlers map entities to DTOs. Core stays independent of contracts.

## Consequences

### Positive

- One definition per payload, documented in OpenAPI.
- No generated files or regeneration step.

### Negative

- A future TypeScript client needs the template's binding setup brought back.

## References

- [ADR-001: Domain-Driven Design](./001-domain-driven-design.md)
- [ADR-003: Rust Backend Stack](./003-rust-backend-stack.md)
