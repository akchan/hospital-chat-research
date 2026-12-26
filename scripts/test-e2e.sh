#!/bin/sh
# 空のデータで起動し、初回起動から順に画面を操作して確認する。
# 本体（hospital-chat）とは別のプロジェクト名で動くため、本体のデータには影響しない。
set -eu
cd "$(dirname "$0")/.."

compose() {
    scripts/compose.sh -f compose.yaml -f e2e/compose.yaml "$@"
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
compose up --detach --wait nginx clamav inspector
FIRST_ADMIN_PASSWORD=$(compose logs --no-log-prefix api | sed -n 's/.*仮パスワード *: *//p')
export FIRST_ADMIN_PASSWORD

status=0
# 外部への経路がなければ、UDPのconnectはパケットを送らずに失敗する
for name in api inspector; do
    compose exec -T "$name" python -c "import socket, sys
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sys.exit('${name}から外部に接続できます' if udp.connect_ex(('192.0.2.1', 9)) == 0 else 0)" || status=1
done
compose run --rm --no-deps playwright npx playwright test "$@" || status=$?

# 画面の操作で作ったデータを、専用のコンテナでバックアップして復元する。apiからは見えない
compose run --rm -T backup || status=1
compose exec -T api python -c "import os, sys
sys.exit('apiからバックアップが見えます' if os.listdir('/backups') else 0)" || status=1
compose stop nginx api
name=$(compose run --rm -T restore | tail -1)
compose run --rm -T restore python -m app.cli restore "$name" || status=1
compose up --detach --wait nginx || status=1
[ "$status" -eq 0 ] || compose logs --tail 60 api nginx clamav inspector
reset
compose down >/dev/null 2>&1
exit "$status"
