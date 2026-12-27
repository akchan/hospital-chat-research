# 単体テスト、静的解析、依存パッケージの脆弱性検査。scripts/check.sh から使う
FROM python:3.13.18-slim-trixie AS backend
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY backend/requirements-dev.txt .
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements-dev.txt
# 配備の設定を調べるテストがあるため、リポジトリと同じ配置にする
COPY backend/ backend/
COPY compose.yaml .gitignore ./
COPY nginx/ nginx/
COPY clamav/ clamav/
WORKDIR /srv/backend
COPY loadtest/run.py loadtest/run.py
RUN useradd --uid 10001 --create-home app
USER app
# GHSA-rr9w-vmjp-9cg9 は、PillowのImageMathで割り算をしたときだけ起きる。このアプリはImageMathを使わない。
# 2026-12-25の時点で修正版がないため除外している。修正版が出たら更新し、この指定を外す
CMD ["sh", "-euxc", "\
    ruff check --no-cache app tests; \
    ruff format --no-cache --check app tests loadtest; \
    mypy --cache-dir /tmp/mypy; \
    python -m pytest -n 4 -p no:cacheprovider; \
    pip-audit --ignore-vuln GHSA-rr9w-vmjp-9cg9 --disable-pip --require-hashes -r requirements.txt; \
    pip-audit --ignore-vuln GHSA-rr9w-vmjp-9cg9 --disable-pip --require-hashes -r requirements-dev.txt"]

FROM node:24.24.0-bookworm-slim AS frontend
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
COPY e2e/package.json e2e/package-lock.json /e2e/
CMD ["sh", "-euxc", "npm run check; npm audit; cd /e2e; npm audit"]
