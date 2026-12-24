#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
[ -f "$root/apps/portal/dist/index.html" ] || { echo "Build the React portal first: npm run portal:build" >&2; exit 1; }
exec bash "$root/scripts/branchmint-native.sh" host-portal "$root/apps/portal/dist"
