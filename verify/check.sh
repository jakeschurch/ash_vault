#!/usr/bin/env bash
set -euo pipefail

# Supply the pinned Lean toolchain with a prebuilt lynx/ directory.
runner="$(rtk realpath "${1:?pass the Lynx runner directory}")"
proof="$(rtk realpath "$(rtk dirname "$0")/expiry.exs")"
workspace="$(rtk mktemp -d)"
trap 'rtk rm -rf -- "$workspace"' EXIT
rtk cp -r "$runner/lynx" "$workspace/lynx"
rtk chmod -R u+w "$workspace/lynx"
cd "$workspace"
export PATH="$runner/bin:$PATH" LYNX_CACHE=0 LEAN_NUM_THREADS=4
rtk elixir "$proof" original
rtk elixir "$proof" weakened
