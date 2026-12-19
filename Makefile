.PHONY: help install update update-latest setup dev test test-bruno test-openwrt lint format type-check boundaries check ci build clean

.DEFAULT_GOAL := help

help:
	@echo "Targets:"
	@echo "  install        Install pnpm and Cargo dependencies"
	@echo "  update         Update dependencies within semver ranges"
	@echo "  update-latest  Update pnpm dependencies to latest stable (Cargo: see README)"
	@echo "  setup          Install and copy the API env file"
	@echo "  dev            Run the API (:3000), restarting on change when watchexec is installed"
	@echo "  test           Rust unit tests"
	@echo "  test-bruno     Bruno API tests (starts the API if needed)"
	@echo "  test-openwrt   shellcheck and tests of the OpenWrt script (needs shellcheck, jq)"
	@echo "  lint           rustfmt, clippy, Rust import paths, Biome, markdownlint"
	@echo "  format         Auto-fix formatting and lint"
	@echo "  type-check     cargo check across the workspace"
	@echo "  boundaries     Enforce crate dependency rules"
	@echo "  check          format + lint + type-check + test + boundaries"
	@echo "  ci             check without writes"
	@echo "  build          Release API binary"
	@echo "  clean          Wipe build output and dependencies"

install:
	pnpm install
	cargo fetch

update:
	pnpm update
	cargo update

update-latest:
	pnpm update-latest
	cargo update

setup: install
	cp -n apps/api/.env.sample apps/api/.env.local 2>/dev/null || true
	mkdir -p -m 0700 .state
	test -s .state/admin-token || (umask 077 && od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > .state/admin-token)

dev:
	bash scripts/dev-api.sh

test:
	cargo test --workspace

test-bruno:
	bash scripts/test-bruno.sh

test-openwrt:
	shellcheck -s sh apps/openwrt/files/proton-pack apps/openwrt/files/proton-pack.defaults apps/openwrt/tests/bin/*
	shellcheck -s sh -e SC2034,SC2317 apps/openwrt/files/proton-pack.init
	shellcheck apps/openwrt/tests/run.sh
	bash apps/openwrt/tests/run.sh

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	bash scripts/lint-rust-imports.sh
	pnpm check:all
	pnpm check:markdown

format:
	cargo fmt --all
	pnpm check:fix:all
	pnpm check:markdown:fix

type-check:
	cargo check --workspace --all-targets --all-features

boundaries:
	pnpm boundaries

check: format lint type-check test boundaries

ci: lint type-check test boundaries

build:
	cargo build --release -p proton-pack-api

clean:
	cargo clean
	find . -name node_modules -type d -prune -exec rm -rf {} +
	find . -name .run -type d -prune -exec rm -rf {} +
