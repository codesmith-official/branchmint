#!/usr/bin/env bash
# Source distribution fallback. Run only after the local owner approves the build.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
command -v cargo >/dev/null || { echo "Install Rust from https://rustup.rs only with your explicit approval." >&2; exit 1; }
cargo build --release --locked --manifest-path "$root/native/Cargo.toml"
echo "BranchMint native release built. Restart the local MCP session."
