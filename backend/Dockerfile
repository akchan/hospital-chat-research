FROM python:3.13.18-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY backend/requirements.txt .
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt

COPY backend/app app

# ボリュームは、ここで作った所有者のまま初期化される
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /data/db /data/files /keys /backups \
    && chown -R app:app /data /keys /backups \
    && chmod 700 /data/db /keys /backups

USER app
EXPOSE 8000

# 接続管理とログイン試行回数をプロセス内に持つため、workerは1つにする
CMD ["uvicorn", "app.main:production", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--workers", "1", "--no-access-log", "--no-server-header", "--no-proxy-headers", \
     "--timeout-graceful-shutdown", "3"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=4 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]
