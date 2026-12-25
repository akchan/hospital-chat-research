#!/bin/sh
# 空のデータで起動し、初回起動から順に画面を操作して確認する。
# 本体（hospital-chat）とは別のプロジェクト名で動くため、本体のデータには影響しない。
set -eu
cd "$(dirname "$0")/.."

root=$(pwd)
# macOSでは、濁点を含むパスの表記の違いが原因でビルドが拒否されることがあるため、表記をそろえる
[ "$(uname)" != Darwin ] || root=$(printf '%s' "$root" | iconv -f UTF-8-MAC -t UTF-8)

compose() {
    docker compose --project-directory "$root" -f compose.yaml -f e2e/compose.yaml "$@"
}

reset() {
    compose rm --force --stop --volumes nginx api >/dev/null 2>&1 || true
    # ウイルス定義は再取得に時間がかかるため残す
    for volume in db files keys backups; do
        docker volume rm --force "hospital-chat-e2e_$volume" >/dev/null
    done
}

mkdir -p e2e/playwright-report e2e/screenshots
reset
compose build --quiet
compose up --detach --wait nginx clamav
FIRST_ADMIN_PASSWORD=$(compose logs --no-log-prefix api | sed -n 's/.*仮パスワード *: *//p')
export FIRST_ADMIN_PASSWORD

status=0
compose run --rm --no-deps playwright npx playwright test "$@" || status=$?
[ "$status" -eq 0 ] || compose logs --tail 60 api nginx clamav
reset
compose down >/dev/null 2>&1
exit "$status"
