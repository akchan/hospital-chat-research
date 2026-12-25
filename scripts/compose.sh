#!/bin/sh
# docker compose と同じ引数で使う。
# macOSで濁点・半濁点を含むフォルダに置くと、パスの表記の違いからビルドが拒否されるため、表記をそろえる。
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
[ "$(uname)" != Darwin ] || root=$(printf '%s' "$root" | iconv -f UTF-8-MAC -t UTF-8)
exec docker compose --project-directory "$root" "$@"
