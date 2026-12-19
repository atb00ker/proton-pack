// Dependency boundaries between workspace crates, checked by `make boundaries`
// (scripts/boundaries.mjs). Cargo already limits a crate to what its Cargo.toml lists; these
// rules stop the wrong entries from being added there.
//
// `from` is a crate name; `to` lists crates it must not depend on directly (normal or build
// dependencies; dev-dependencies are only compiled for tests and are not checked).

/** @type {{ forbidden: { name: string, severity: "error" | "warn", comment: string, from: string, to: string[], optional?: boolean }[] }} */
export default {
  forbidden: [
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
  ],
};
