FROM python:3.13.18-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY backend/requirements-dev.txt .
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements-dev.txt
COPY backend/app app
COPY loadtest/run.py run.py
RUN useradd --uid 10001 --no-create-home app
USER app
CMD ["python", "run.py"]
