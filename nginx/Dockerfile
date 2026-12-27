FROM node:24.24.0-bookworm-slim AS build
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31.7-alpine3.24
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/start.sh /start.sh
COPY --from=build /src/dist /usr/share/nginx/html
EXPOSE 8080
# 設定ファイルは書き換えない。ALLOWED_HOSTSから作る部分だけを/tmpに置いて、nginxを起動する
ENTRYPOINT ["/bin/sh", "/start.sh"]
HEALTHCHECK --interval=15s --timeout=3s --retries=4 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/icon.svg"]
