#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/ci-scope.sh"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
git init -q "--object-format=${OBJECT_FORMAT:-sha1}"
git config user.name 'Scope test'
git config user.email 'scope@example.test'
git config commit.gpgsign false

commit() {
  git add -A
  git commit -qm fixture
}
expect() {
  local actual
  actual=$(bash "$script" "$1" "$2" | cut -d= -f2 | paste -sd ' ')
  if [[ "$actual" != "$3" ]]; then
    printf 'Expected rust, lint, image and openwrt flags %s, got %s\n' "$3" "$actual" >&2
    exit 1
  fi
}

mkdir -p apps/api packages/core
touch README.md
commit
base=$(git rev-parse HEAD)
full='true true true true'
expect workflow_dispatch "$base" "$full"
expect push invalid "$full"
expect pull_request "$base" "$full"
touch apps/api/server.rs
commit
expect pull_request "$base" 'true false false false'
git mv apps/api/server.rs 'renamed notes.md'
commit
expect push "$(git rev-parse HEAD^)" 'true true false false'
git rm -q 'renamed notes.md'
commit
expect push "$(git rev-parse HEAD^)" 'false true false false'
touch packages/core/lib.rs
commit
expect push "$(git rev-parse HEAD^)" 'true false false false'
touch apps/api/Dockerfile
commit
expect push "$(git rev-parse HEAD^)" 'true false true false'
mkdir -p packages/proton/src scripts
for path in packages/proton/src/api.rs packages/proton/src/provider.rs scripts/test-catalog-memory.py; do
  touch "$path"
  commit
  expect pull_request "$(git rev-parse HEAD^)" 'true false true false'
done
touch biome.json
commit
expect push "$(git rev-parse HEAD^)" 'false true false false'
touch Cargo.lock
commit
expect push "$(git rev-parse HEAD^)" 'true false true false'
mkdir -p apps/openwrt/files
touch apps/openwrt/files/proton-pack
commit
expect push "$(git rev-parse HEAD^)" 'false false false true'
touch boundaries.config.mjs
commit
expect push "$(git rev-parse HEAD^)" "$full"
touch unknown
commit
expect push "$(git rev-parse HEAD^)" "$full"

# The repository uses SHA-256 object ids; run the same cases there once.
if [[ -z "${OBJECT_FORMAT:-}" ]]; then
  OBJECT_FORMAT=sha256 bash "$here/test-ci-scope.sh"
fi
