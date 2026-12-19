# Dotted Operational Key Examples

Use these for **logs and infrastructure errors only**, not for client-facing `DomainError` messages.

## API

```rust
tracing::info!(host, port, environment = %config.environment, "api.server.listening");
tracing::info!(signal = "SIGTERM", "api.server.shutdown");
// Before the logger exists, binaries print the key and detail to stderr:
// api.server.start.failed api.config.env.invalid ENVIRONMENT
```

## Adapters

```rust
DomainError::internal("proton.servers.refresh.failed", error)

#[error("proton.session.file.unreadable")]
Unreadable,

tracing::info!(servers, "proton.servers.refreshed");
```

## Middleware

```rust
tracing::warn!(status, code, reason, request_id, "middleware.error.client");
tracing::info!(method, path, status, duration_ms, request_id, "middleware.http.ok");
```

## Domain (Human, Not Dotted)

```rust
// GOOD
DomainError::validation("Name is required.").with_field("name")

// BAD for a client-facing error
DomainError::validation("core.widget.name.invalid.required")
```
