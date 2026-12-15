#!/usr/bin/env bash
set -euo pipefail

version=${1:?expected the signed release version}
output=$(realpath "${2:?expected an archive directory}")
test "$version" = "$(sed -nE 's/^ *version: "([^"]+)",?$/\1/p' mix.exs)"
test "$version" = "$(sed -nE 's/^ *@version "([^"]+)"$/\1/p' ash_vault_rustler/mix.exs)"
test "$version" = "$(sed -nE 's/^version = "([^"]+)"$/\1/p' ash_vault_rustler/native/ashvault_nif/Cargo.toml | head -1)"

case "${RELEASE_PACKAGE:?}" in
  ash_vault) ;;
  ash_vault_rustler)
    revision=$(git rev-parse HEAD)
    cd ash_vault_rustler
    export ASH_VAULT_RUSTLER_BUILD=1
    export RUSTLER_PRECOMPILED_GLOBAL_CACHE_PATH="$output/native"
    mkdir -p "$RUSTLER_PRECOMPILED_GLOBAL_CACHE_PATH"
    ;;
  *) exit 1 ;;
esac

export SOURCE_DATE_EPOCH=315532800
mix local.hex --force --if-missing
mix local.rebar --force --if-missing
mix deps.get
MIX_ENV=test mix compile --warnings-as-errors
mix test
mix docs --warnings-as-errors
test -f doc/index.html

if [[ $RELEASE_PACKAGE = ash_vault_rustler ]]; then
  # The signed checkout supplies the parent until both archives are ready.
  python3 ../ci/releases/hex/native.py "$version" "$revision" >"$output/tested.sha256"
  mix compile --force
  mix nif.checksum
  (cd "$RUSTLER_PRECOMPILED_GLOBAL_CACHE_PATH" && sha256sum -- *.so.tar.gz) | sort -k2 >"$output/downloaded.sha256"
  cmp "$output/tested.sha256" "$output/downloaded.sha256"
  export ASH_VAULT_RUSTLER_HEX=1
fi
mix hex.build --output "$output/package.tar"

# ExDoc respects SOURCE_DATE_EPOCH in the book, but Erlang stamps the ZIP
# entries with wall time. Preserve their order and the uncompressed mimetype.
python3 - <<'PY'
from pathlib import Path
from zipfile import ZipFile, ZipInfo

# The hidden .build.epub is ExDoc's manifest, not a ZIP.
book, = Path("doc").glob("[!.]*.epub")
staged = book.with_suffix(".epub.tmp")
with ZipFile(book) as source, ZipFile(staged, "w") as target:
    for entry in source.infolist():
        target.writestr(ZipInfo(entry.filename), source.read(entry), compress_type=entry.compress_type)
staged.replace(book)
PY
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -C doc -cf - . | gzip -n >"$output/docs.tar.gz"
