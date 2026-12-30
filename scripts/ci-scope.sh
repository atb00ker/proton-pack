#!/usr/bin/env bash
# Only skip checks for positively identified paths. Include both sides of renames.
set -eu

classify() (
  case "$1" in
    push|pull_request) ;;
    *) return 1 ;;
  esac
  [[ "$2" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || return 1
  git merge-base --is-ancestor "$2" HEAD 2>/dev/null || return 1

  paths=$(mktemp) || return 1
  trap 'rm -f -- "$paths"' EXIT
  git diff --no-renames --name-only -z "$2" HEAD -- > "$paths" || return 1
  [[ -s "$paths" ]] || return 1
  rust=false lint=false image=false openwrt=false
  while IFS= read -r -d '' path; do
    case "$path" in
      *.md|biome.json|.vscode/*.json) lint=true ;;
      apps/api/Dockerfile|.dockerignore|apps/api/src/bin/*|\
      packages/proton/src/api.rs|packages/proton/src/provider.rs|scripts/test-catalog-memory.py|\
      Cargo.lock|Cargo.toml|rust-toolchain.toml|apps/api/Cargo.toml|packages/*/Cargo.toml)
        rust=true image=true ;;
      apps/api/*|packages/*|rustfmt.toml) rust=true ;;
      apps/openwrt/*) openwrt=true ;;
      *) return 1 ;;
    esac
  done < "$paths"
  printf 'rust=%s\nlint=%s\nimage=%s\nopenwrt=%s\n' "$rust" "$lint" "$image" "$openwrt"
)

classify "${1-}" "${2-}" || printf 'rust=true\nlint=true\nimage=true\nopenwrt=true\n'
