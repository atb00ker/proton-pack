# Domains

Each business domain gets its own module here, following the clean / DDD layout used across our projects:

```text
domains/<domain>/
├── entities.rs               # Domain types and invariants
├── ports.rs                  # Traits implemented by adapters
├── service.rs                # Use cases
└── mod.rs
├── repositories/             # Repository traits (ports), no database code
│   └── mod.rs
├── services/                 # Application services orchestrating the domain
│   └── mod.rs
└── mod.rs                    # Public exports for the domain (the barrel)
```

## Rules

- Entities and services contain business logic only. They never use `axum` or any other framework crate.
- Repository traits (ports) live here; their implementations live in adapter crates.
- Services return `DomainResult<T>` and fail with `DomainError` variants that carry human-readable messages. HTTP mapping lives in `proton-pack-middleware`.
- Re-export a domain's public API from `packages/core/src/lib.rs`.
- Colocate unit tests in a `#[cfg(test)] mod tests` block at the bottom of the file under test.

See `docs/adr/001-domain-driven-design.md` for the full workflow of adding a domain end to end.
