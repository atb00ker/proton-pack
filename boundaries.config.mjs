// Dependency boundaries between workspace crates, checked by `pnpm boundaries`
// (scripts/boundaries.mjs). Cargo already limits a crate to what its Cargo.toml lists; these
// rules stop the wrong entries from being added there.
//
// `from` is a crate name; `to` lists crates it must not depend on directly (normal or build
// dependencies; dev-dependencies are only compiled for tests and are not checked).
// `only` lists everything a crate may depend on, so a new dependency fails until it is approved.

/** @type {{ forbidden: { name: string, severity: "error" | "warn", comment: string, from: string, to?: string[], only?: string[], optional?: boolean }[] }} */
export default {
  forbidden: [
    {
      name: "core-approved-only",
      severity: "error",
      comment:
        "packages/core may depend on these crates only. Put IO, frameworks and SDKs behind a port in an adapter crate; only the owner approves a new one (see .claude/skills/code-quality/ARCHITECTURE.md)",
      from: "proton-pack-core",
      only: ["async-trait", "serde_json", "sha2", "thiserror"],
    },
    {
      name: "core-no-infrastructure",
      severity: "error",
      comment:
        "packages/core must not depend on apps, contracts, middleware, logger, or HTTP/logging implementations",
      from: "proton-pack-core",
      to: [
        "proton-pack-api",
        "proton-pack-contracts",
        "proton-pack-logger",
        "proton-pack-middleware",
        "axum",
        "hyper",
        "tower",
        "tower-http",
        "tracing-subscriber",
        "utoipa",
      ],
    },
    {
      name: "contracts-no-infrastructure",
      severity: "error",
      comment:
        "packages/contracts must stay transport-agnostic (no core, apps, middleware, or axum)",
      from: "proton-pack-contracts",
      to: ["proton-pack-api", "proton-pack-core", "proton-pack-middleware", "axum"],
    },
    {
      name: "middleware-no-apps",
      severity: "error",
      comment: "packages/middleware must not depend on apps",
      from: "proton-pack-middleware",
      to: ["proton-pack-api"],
    },
    {
      name: "logger-no-apps",
      severity: "error",
      comment: "packages/logger must not depend on apps, contracts, or HTTP crates",
      from: "proton-pack-logger",
      to: ["proton-pack-api", "proton-pack-contracts", "proton-pack-middleware", "axum"],
    },
    {
      name: "proton-adapter",
      severity: "error",
      comment:
        "packages/proton implements a core port; no apps, contracts, middleware, logger, or HTTP server crates",
      from: "proton-pack-proton",
      to: [
        "proton-pack-api",
        "proton-pack-contracts",
        "proton-pack-logger",
        "proton-pack-middleware",
        "proton-pack-wireguard",
        "axum",
        "utoipa",
      ],
    },
    {
      name: "desktop-no-server-infrastructure",
      severity: "error",
      comment:
        "the desktop uses shared contracts, domain types and file helpers without a server adapter",
      from: "proton-pack-desktop",
      to: [
        "proton-pack-api",
        "proton-pack-logger",
        "proton-pack-middleware",
        "proton-pack-proton",
        "proton-pack-wireguard",
        "axum",
        "utoipa",
      ],
    },
    {
      name: "state-adapter",
      severity: "error",
      comment:
        "packages/state implements a core port with plain files; no apps, other adapters, or HTTP crates",
      from: "proton-pack-state",
      to: [
        "proton-pack-api",
        "proton-pack-contracts",
        "proton-pack-logger",
        "proton-pack-middleware",
        "proton-pack-proton",
        "proton-pack-wireguard",
        "axum",
        "reqwest",
        "utoipa",
      ],
    },
    {
      name: "wireguard-adapter",
      severity: "error",
      comment:
        "packages/wireguard implements a core port with netlink; no apps, other adapters, or HTTP crates",
      from: "proton-pack-wireguard",
      to: [
        "proton-pack-api",
        "proton-pack-contracts",
        "proton-pack-logger",
        "proton-pack-middleware",
        "proton-pack-proton",
        "proton-pack-state",
        "axum",
        "reqwest",
        "utoipa",
      ],
    },
    {
      name: "core-no-outbound",
      severity: "error",
      comment: "packages/core reaches Proton, files and the network only through its ports",
      from: "proton-pack-core",
      to: [
        "proton-pack-proton",
        "proton-pack-state",
        "proton-pack-wireguard",
        "reqwest",
        "pgp",
        "bcrypt",
        "defguard_wireguard_rs",
        "netlink-sys",
      ],
    },
  ],
};
