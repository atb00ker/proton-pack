# Proton Pack Development

Before starting a substantial task, check the current [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md) and its linked rules and skills on the default branch. Follow the guidance relevant to the task alongside the user’s latest instructions and this repository’s instructions. If DotMCP is unavailable, use the owner’s reviewed brief and local guidance, and report the access limitation.

Start with the [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md). Follow its links for the current task, including planning, review and shipping. This file maps those steps to the workspace. When private DotMCP access is unavailable, use the owner's reviewed brief and the repository's own instructions.

Proton Pack is one `protonvpn` container (Rust, axum) that holds the Proton session, serves WireGuard peers to OpenWrt routers and optionally runs its own tunnel, plus a minimal OpenWrt package. The design and its decisions are in the [GitHub issues](https://github.com/atb00ker/proton-pack/issues), starting with #8. There is no web app and no database.

## Workspace

| Area | Local guidance |
| --- | --- |
| Layers and dependencies | [Architecture](.claude/skills/architecture/SKILL.md), [ADR-001](docs/adr/001-domain-driven-design.md) and [boundary checks](boundaries.config.mjs) |
| Domain features | Entities, services and ports in `packages/core`, adapters in their own `packages/` crate, wiring in `apps/api` ([ADR-001](docs/adr/001-domain-driven-design.md#how-to-add-a-domain-end-to-end)) |
| HTTP and shared types | [API response patterns](.claude/skills/api-response-patterns/SKILL.md), [contracts](docs/adr/004-contracts.md), [OpenAPI](docs/openapi.md) and [Bruno tests](.claude/skills/bruno-tests/SKILL.md) |
| Container and runtime | [Container runtime](.claude/rules/homelab.md), [container deployment](docs/deployment-container.md) and [environment variables](docs/env.md) |
| Logs and errors | [Structured logging](.claude/rules/structured-logging.md) and [error messages](.claude/skills/dotted-error-messages/SKILL.md) |
| Security review | [Proton Pack review](.claude/skills/proton-pack-review/SKILL.md) and [security policy](SECURITY.md) |
| Maintenance | [Version files](.claude/skills/version-bump/SKILL.md), [dependency updates](docs/dependency-updates.md) and [template conventions](https://github.com/atb00ker/template-rust-init/blob/main/docs/template/README.md) |

The [package map](README.md#package-map) describes the checkout. Read applicable [path rules](.claude/rules/) for the files you touch. The API uses port 3000 by default.

## Local Checks

Select checks using [DotMCP's verification guidance](https://github.com/atb00ker/dotmcp/blob/main/development/skills/run-checks/SKILL.md) and the repository's [CI path selection](scripts/ci-scope.sh). Run commands from the workspace root.

| Change | Commands |
| --- | --- |
| Markdown, rules or skills | `pnpm check:markdown` and `pnpm exec markdownlint ".claude/**/*.md"` for hidden instructions. Verify changed links and examples. |
| Rust | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `bash scripts/lint-rust-imports.sh`, `cargo test --workspace`, `pnpm boundaries` |
| JSON or scripts | `pnpm check:all`, and `bash scripts/test-ci-scope.sh` after changing the CI scope |
| API behavior | `bash scripts/test-bruno.sh` builds and starts the API when nothing listens on port 3000 |
| OpenWrt package | `make test-openwrt` (needs shellcheck and jq) |
| Container | `docker build -f apps/api/Dockerfile .`, then run it and probe `/health` |
| Integrated workspace or dependency changes | `make check` formats files, runs lint, type checks, tests and boundaries. After a dependency change, `make audit` checks advisories, licenses and sources against [`deny.toml`](deny.toml); the Security workflow runs it too. |

Use `make help` to discover targets in this checkout.

After a Biome upgrade, run `pnpm biome migrate --write` if fields are deprecated. Keep the local schema path in `biome.json`.

## Local Safeguards

- [Claude permissions](.claude/settings.json) govern local commands. Never put Proton account material, WireGuard private keys or client tokens in the repository, images, logs or test fixtures.
- Husky runs [staged checks](.husky/pre-commit) and the [push guard](.husky/pre-push). Refresh the cached default after a branch change with `git remote set-head origin --auto`. The [local deletion helper](scripts/delete-merged-branch) requires verified ancestry. Follow [DotMCP shipping](https://github.com/atb00ker/dotmcp/blob/main/development/skills/ship-change/SKILL.md) for rebased changes.
