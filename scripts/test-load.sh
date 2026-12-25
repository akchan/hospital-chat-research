#!/bin/sh
# 負荷試験。本体とは別のデータを使い、終わったら削除する。
# 引数はそのまま渡す（例: scripts/test-load.sh --users 200 --rate 5）
set -eu
cd "$(dirname "$0")/.."

compose() {
    scripts/compose.sh -f compose.yaml -f loadtest/compose.yaml "$@"
}

compose build --quiet
compose down --volumes >/dev/null 2>&1
compose up --detach --wait nginx
compose exec -T api python -m app.cli seed --users 3000 >/dev/null

status=0
compose run --rm --no-deps loadtest python run.py "$@" || status=$?
compose down --volumes >/dev/null 2>&1
exit "$status"
