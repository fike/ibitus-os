#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Unified Rust test runner for CI and local verification (uses cargo-nextest when available).
set -euo pipefail

MODE="workspace"

usage() {
  cat <<EOF
Usage: $(basename "$0") [--all-features | --lib | --tests] [-h|--help]

Runs workspace Rust tests via cargo-nextest when available (plus doctests when
applicable), falling back cleanly to cargo test. Set IBITUS_NO_NEXTEST=1 to force
cargo test.
EOF
}

if [[ $# -gt 1 ]]; then
  echo "ERROR: at most one mode flag may be specified" >&2
  usage >&2
  exit 2
fi

if [[ $# -eq 1 ]]; then
  case "$1" in
    --all-features)
      MODE="all-features"
      ;;
    --lib)
      MODE="lib"
      ;;
    --tests)
      MODE="tests"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
fi

USE_NEXTEST=0
if [[ "${IBITUS_NO_NEXTEST:-0}" != "1" ]] && command -v cargo-nextest >/dev/null 2>&1; then
  USE_NEXTEST=1
fi

case "$MODE" in
  all-features)
    if [[ "$USE_NEXTEST" -eq 1 ]]; then
      cargo nextest run --workspace --all-features --locked
      cargo test --doc --workspace --all-features --locked
    else
      cargo test --workspace --all-features --locked
    fi
    ;;
  lib)
    if [[ "$USE_NEXTEST" -eq 1 ]]; then
      cargo nextest run --workspace --lib --locked
    else
      cargo test --workspace --lib --locked
    fi
    ;;
  tests)
    if [[ "$USE_NEXTEST" -eq 1 ]]; then
      cargo nextest run --workspace --tests --locked
    else
      cargo test --workspace --tests --locked
    fi
    ;;
  workspace)
    if [[ "$USE_NEXTEST" -eq 1 ]]; then
      cargo nextest run --workspace --locked
      cargo test --doc --workspace --locked
    else
      cargo test --workspace --locked
    fi
    ;;
esac
