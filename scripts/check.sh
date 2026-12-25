#!/bin/sh
# すべてのテストと検査を実行する。必要なのはDockerだけ
set -eu
cd "$(dirname "$0")/.."

scripts/compose.sh -f checks/compose.yaml build --quiet
for part in frontend backend; do
    scripts/compose.sh -f checks/compose.yaml run --rm "$part"
done
scripts/compose.sh -f checks/compose.yaml down >/dev/null 2>&1
scripts/test-e2e.sh
echo "すべて合格しました"
