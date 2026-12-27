#!/bin/sh
# ALLOWED_HOSTSを指定した場合は、その名前のHostだけを受け付ける。指定がなければ、すべて受け付ける。
# nginx.confは書き換えず、環境ごとに変わる部分だけを/tmpに作って読み込ませる
set -eu
dir=${1:-/tmp}
: > "$dir/server_name.conf"
: > "$dir/default_server.conf"

set -f
# shellcheck disable=SC2046
set -- $(printf '%s' "${ALLOWED_HOSTS:-}" | tr ',' ' ')
if [ "$#" -gt 0 ]; then
    for name; do
        if ! printf '%s\n' "$name" | grep -Eq '^([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])$'; then
            echo "ALLOWED_HOSTS には、ホスト名かIPアドレスをポート番号なしで指定してください: $name" >&2
            exit 1
        fi
    done
    # 127.0.0.1はヘルスチェック、nginxはE2Eテストと負荷試験が使う
    printf 'server_name %s 127.0.0.1 localhost nginx;\n' "$*" > "$dir/server_name.conf"
    printf 'server {\n    listen 8080 default_server;\n    return 444;\n}\n' \
        > "$dir/default_server.conf"
fi
exec nginx -g 'daemon off;'
