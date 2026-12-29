#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

cargo test -q
cargo clippy -q --all-targets -- -D warnings

if [[ "${1:-}" == "--live" ]]; then
  if [[ -z "${SPACESHIP_PROXY_URL:-}" && ( -z "${SPACESHIP_API_KEY:-}" || -z "${SPACESHIP_API_SECRET:-}" ) ]]; then
    echo "Set SPACESHIP_API_KEY + SPACESHIP_API_SECRET (or SPACESHIP_PROXY_URL) for --live" >&2
    exit 1
  fi
  bin="target/debug/spaceship-domain-tools-mcp"
  cargo build -q
  "$bin" list-tools >/dev/null
  "$bin" call account --args '{"action":"security_policy"}'
  "$bin" call domains --args '{"action":"list","take":5}'
fi
