.PHONY: help install update update-latest setup dev test test-openwrt lint-shell audit check build clean

.DEFAULT_GOAL := help

help:
	@echo "Targets:"
	@echo "  install        Install pnpm and Cargo dependencies"
	@echo "  update         Update dependencies within semver ranges"
	@echo "  update-latest  Update pnpm dependencies to latest stable (Cargo: see README)"
	@echo "  setup          Install, copy env, write an administrator token"
	@echo "  dev            Run the API (:3000), restarting on change when watchexec is installed"
	@echo "  test           Rust unit tests"
	@echo "  test-openwrt   shellcheck and tests of the OpenWrt script (needs shellcheck, jq)"
	@echo "  audit          Dependency advisories, licenses, and sources (needs cargo-deny and the network)"
	@echo "  check          Format, lint, type-check, test, and check dependency boundaries"
	@echo "  lint-shell     Check repository shell scripts, hooks and desktop test scripts"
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

lint-shell:
	shellcheck -x scripts/*.sh scripts/delete-merged-branch apps/desktop/tests/run.sh apps/api/tests/tunnel-firewall.sh
	shellcheck -s sh .husky/pre-commit .husky/pre-push

test-openwrt:
	shellcheck -s sh apps/openwrt/files/proton-pack apps/openwrt/files/proton-pack.defaults apps/openwrt/files/proton-pack.iface apps/openwrt/tests/bin/*
	shellcheck -s sh -e SC2034,SC2317 apps/openwrt/files/proton-pack.init
	shellcheck apps/openwrt/tests/run.sh apps/openwrt/tests/policy.sh
	bash apps/openwrt/tests/run.sh
	bash apps/openwrt/tests/policy.sh

check: lint-shell
	cargo fmt --all
	pnpm check:fix:all
	pnpm check:markdown:fix
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	bash scripts/lint-rust-imports.sh
	$(MAKE) --no-print-directory test
	pnpm boundaries

# The Security workflow runs the same checks; `deny.toml` holds the rules.
audit:
	@command -v cargo-deny >/dev/null || (echo "Install cargo-deny first: cargo install --locked cargo-deny" && false)
	cargo deny --all-features check
	pnpm audit --prod

build:
	cargo build --release -p proton-pack-api

clean:
	cargo clean
	find . -name node_modules -type d -prune -exec rm -rf {} +
	find . -name .run -type d -prune -exec rm -rf {} +
