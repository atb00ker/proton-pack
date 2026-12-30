<!-- markdownlint-disable MD033 MD041 -->

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo/svg/proton-pack-icon-on-dark.svg" />
  <img src="docs/brand/logo/svg/proton-pack-icon.svg" width="88" height="88" alt="" />
</picture>

# Proton Pack

[![Rust](https://img.shields.io/badge/Rust-2024-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)

</div>

Proton Pack brings ProtonVPN connectivity to places where the official client is unavailable or awkward: a Linux Docker container, a very small OpenWrt router, and an optional Linux desktop service. One `protonvpn` container on an always-on x86-64 host holds the Proton session, hands WireGuard peers to the router and desktop clients and can run its own tunnel for containers that join its network. The router package only needs WireGuard and a small shell script.

The repository follows the [RustInit](https://github.com/atb00ker/template-rust-init) conventions: a Rust (axum) API on a clean, domain-driven structure. It has no web app and no database. The roadmap lives in the [GitHub issues](https://github.com/atb00ker/proton-pack/issues).

---

## Prerequisites

- Rust stable (see `rust-toolchain.toml`; rustup installs it on first build)
- Node.js 22 (see `.nvmrc`) and pnpm 10 for Biome, markdownlint, Bruno and the boundaries check
- Docker to build the container
- Make (optional, recommended)
- Optional: [`watchexec`](https://github.com/watchexec/watchexec) (`cargo install --locked watchexec-cli`) to restart the API on change

---

## Quick Start

```bash
make setup          # install dependencies, copy apps/api/.env.local
make dev            # API on :3000
```

The OpenAPI document is at <http://localhost:3000/doc> and Swagger UI at <http://localhost:3000/ui>.

---

## Make Commands

| Command | Description |
| --- | --- |
| `make install` | Install pnpm and Cargo dependencies |
| `make update` | Update dependencies within semver ranges |
| `make update-latest` | Update pnpm dependencies to latest stable; bump Cargo versions in `Cargo.toml` by hand |
| `make setup` | Install and copy the API env file |
| `make dev` | Run the API |
| `make test` | Rust unit tests |
| `make test-openwrt` | shellcheck and tests of the OpenWrt script |
| `make audit` | Dependency advisories, licenses, and sources |
| `make check` | Format, lint, type-check, test, and check dependency boundaries |
| `make build` | Release API binary |
| `make clean` | Wipe build output and dependencies |

`bash scripts/test-bruno.sh` runs the Bruno API tests.

After `make update` or `make update-latest`, run `make check` to catch breaking changes.

---

## Package Map

| Path | Package | Responsibility |
| --- | --- | --- |
| `apps/api` | `proton-pack-api` | axum HTTP server, composition root, env parsing, OpenAPI routes |
| `apps/openwrt` | `proton-pack` (OpenWrt) | Router package: keeps a WireGuard interface on a server the API hands out ([README](./apps/openwrt/README.md)) |
| `apps/desktop` | `proton-pack-desktop` | Optional Linux client that applies signed broker configurations ([README](./apps/desktop/README.md)) |
| `packages/core` | `proton-pack-core` | Domain entities, services, ports, shared errors and types |
| `packages/middleware` | `proton-pack-middleware` | Security headers, error handler, request id, request logger |
| `packages/logger` | `proton-pack-logger` | tracing subscriber (readable locally, JSON elsewhere) |
| `packages/contracts` | `proton-pack-contracts` | API DTOs and OpenAPI schemas |
| `packages/proton` | `proton-pack-proton` | Proton API client: SRP sign-in, second factor, session refresh, server list, certificates (implements `VpnProvider`) |
| `packages/state` | `proton-pack-state` | Private files in the state directory (implements `ClientStore` and `TunnelKeyStore`) |
| `packages/wireguard` | `proton-pack-wireguard` | The container's WireGuard interface and routes over netlink (implements `TunnelDriver`) |

---

## Environment Variables

See [docs/env.md](./docs/env.md) for the full reference.

---

## Documentation

- **Architecture**: [docs/adr/001-domain-driven-design.md](./docs/adr/001-domain-driven-design.md) (layering, dependency rules, adding a domain end to end)
- **Rust backend stack**: [docs/adr/003-rust-backend-stack.md](./docs/adr/003-rust-backend-stack.md)
- **Contracts**: [docs/adr/004-contracts.md](./docs/adr/004-contracts.md)
- **Idea and architecture**: [docs/IDEA.md](./docs/IDEA.md) and [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- **Product**: [requirements](./docs/product/requirements.md) and [coverage](./docs/product/coverage.md)
- **Design**: [ADR-005](./docs/adr/005-protonvpn-container.md), one `protonvpn` container for the router API and the tunnel
- **Environment variables**: [docs/env.md](./docs/env.md)
- **Data on the server**: [docs/server-data.md](./docs/server-data.md) (every stored field, and who reads it)
- **Dependency updates**: [docs/dependency-updates.md](./docs/dependency-updates.md)
- **OpenAPI / Swagger**: [docs/openapi.md](./docs/openapi.md)
- [Deploy the container](./docs/deployment-container.md)
- **Shared conventions** (what flows from the template to other repos, and how): [docs/template/README.md](https://github.com/atb00ker/template-rust-init/blob/main/docs/template/README.md)
- [Agent instructions](./CLAUDE.md) for local commands, hooks, path rules and the [development working agreement](./.claude/DEVELOPMENT.md)

---

## License

[MIT](./LICENSE). Dependencies keep their own licenses. The Proton protocol is implemented from its public description, not copied from Proton's GPL-3.0 clients. The SRP client is ported from Proton's MIT-licensed go-srp; see [THIRD-PARTY.md](./THIRD-PARTY.md).

See [BRANDING.md](BRANDING.md) for logo and icon reuse, including in forks.
