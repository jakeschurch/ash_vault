#!/bin/sh
# Use the candidate archive in this job's clean checkout. Its release checksum
# does not exist yet, so supply a temporary manifest for this target alone.
set -eu
export RUSTLER_PRECOMPILED_GLOBAL_CACHE_PATH="$PWD/artifacts"
export MIX_ENV=test
cd ash_vault_rustler
manifest=checksum-Elixir.AshVaultRustler.Native.exs
cp "$manifest" "$manifest.orig"
trap 'mv -f "$manifest.orig" "$manifest"' EXIT
elixir -e '
  file = System.fetch_env!("ARTIFACT")
  path = Path.join(System.fetch_env!("RUSTLER_PRECOMPILED_GLOBAL_CACHE_PATH"), file)
  hash = :crypto.hash(:sha256, File.read!(path)) |> Base.encode16(case: :lower)
  IO.puts(inspect(%{file => "sha256:" <> hash}))
' > "$manifest"

mix local.hex --force
mix local.rebar --force
mix deps.get --only test
mix test test/cipher_test.exs test/key_cache_test.exs
test -f "_build/test/lib/ash_vault_rustler/priv/native/${ARTIFACT%.tar.gz}"
