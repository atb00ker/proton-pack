#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/ci-scope.sh"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
git init -q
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
    printf 'Expected rust, lint and image flags %s, got %s\n' "$3" "$actual" >&2
    exit 1
  fi
}

mkdir -p apps/api packages/core
touch README.md
commit
base=$(git rev-parse HEAD)
full='true true true'
expect workflow_dispatch "$base" "$full"
expect push invalid "$full"
expect pull_request "$base" "$full"
touch apps/api/server.rs
commit
expect pull_request "$base" 'true false false'
git mv apps/api/server.rs 'renamed notes.md'
commit
expect push "$(git rev-parse HEAD^)" 'true true false'
git rm -q 'renamed notes.md'
commit
expect push "$(git rev-parse HEAD^)" 'false true false'
touch packages/core/lib.rs
commit
expect push "$(git rev-parse HEAD^)" 'true false false'
touch apps/api/Dockerfile
commit
expect push "$(git rev-parse HEAD^)" 'true false true'
touch biome.json
commit
expect push "$(git rev-parse HEAD^)" 'false true false'
touch Cargo.lock
commit
expect push "$(git rev-parse HEAD^)" 'true false true'
touch unknown
commit
expect push "$(git rev-parse HEAD^)" "$full"
