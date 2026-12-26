#!/bin/sh
# 使っているソフトウェアの一覧（SBOM、CycloneDX形式）を sbom/ に出力する。
# イメージに含まれるOSとPythonのパッケージはSyftで、画面のビルドに使うnpmのパッケージはnpmで調べる。
set -eu
cd "$(dirname "$0")/.."

syft=anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03
clamav=$(sed -n 's/^ *image: \(clamav.*\)/\1/p' compose.yaml | head -1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

scripts/compose.sh build --quiet
docker pull --quiet --platform linux/amd64 "$clamav" >/dev/null
mkdir -p sbom
for item in "api hospital-chat-api" "nginx hospital-chat-nginx" "clamav $clamav"; do
    name=${item%% *}
    docker save "${item#* }" --output "$work/image.tar"
    # Dockerを操作できるソケットは渡さず、書き出したイメージだけを読ませる
    docker run --rm --interactive --network none --read-only --tmpfs /tmp:size=4g \
        --env SYFT_CHECK_FOR_APP_UPDATE=false --volume "$work/image.tar:/image.tar:ro" \
        "$syft" docker-archive:/image.tar --quiet --output cyclonedx-json >"sbom/$name.cdx.json"
done
scripts/compose.sh -f checks/compose.yaml build --quiet frontend
scripts/compose.sh -f checks/compose.yaml run --rm -T frontend \
    npm sbom --package-lock-only --sbom-format cyclonedx >sbom/frontend.cdx.json
ls -l sbom
