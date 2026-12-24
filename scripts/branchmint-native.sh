#!/usr/bin/env bash
# Portable plugin launcher. No implicit downloads or builds.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
os="$(uname -s)"; arch="$(uname -m)"
case "$os" in
 MINGW*|MSYS*|CYGWIN*) platform=windows; ext=.exe;;
 Darwin) platform=macos; ext=;;
 Linux) platform=linux; ext=;;
 *) echo "Unsupported BranchMint OS: $os" >&2; exit 1;;
esac
case "$arch" in x86_64|amd64) arch=x64;; arm64|aarch64) arch=arm64;; *) echo "Unsupported architecture" >&2; exit 1;; esac
asset="branchmint-${platform}-${arch}${ext}"
binary="$root/bin/$asset"
if [ -f "$binary" ]; then
  checksum="$root/bin/$asset.sha256"
  [ -f "$checksum" ] || { echo "Missing release checksum" >&2; exit 1; }
  expected="$(cat "$checksum")"
  if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum "$binary" | cut -d' ' -f1)";
  elif command -v shasum >/dev/null 2>&1; then actual="$(shasum -a 256 "$binary" | cut -d' ' -f1)";
  else echo "SHA-256 verifier unavailable" >&2; exit 1; fi
  [ "$expected" = "$actual" ] || { echo "Release binary checksum mismatch" >&2; exit 1; }
elif [ -f "$root/native/target/release/branchmint-native$ext" ]; then
  binary="$root/native/target/release/branchmint-native$ext"
else
  echo "BranchMint native binary not installed. See README: use the verified packaged release, or approve a locked local Rust source build. No automatic download or install was attempted." >&2
  exit 1
fi
exec "$binary" "$@"
