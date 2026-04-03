FROM python:3.11-slim

ARG PIP_INDEX_URL=https://pypi.org/simple
ARG PIP_DEFAULT_TIMEOUT=120

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PIP_NO_CACHE_DIR=1
ENV PIP_INDEX_URL=${PIP_INDEX_URL}
ENV PIP_DEFAULT_TIMEOUT=${PIP_DEFAULT_TIMEOUT}
ENV TZ=Asia/Shanghai

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential openssh-client tzdata \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN python -m pip install --retries 8 -r requirements.txt

COPY . .

RUN mkdir -p /app/instance /mnt/shared

ENV FLASK_ENV=production
ENV SECRET_KEY=change-me-in-production
ENV JWT_SECRET_KEY=change-me-jwt-in-production
ENV FILE_BROWSER_ROOT=/mnt/shared
ENV GUNICORN_WORKERS=1
ENV GUNICORN_THREADS=4
ENV GUNICORN_TIMEOUT=120
ENV HOST_METRICS_POLLER_ENABLED=true
ENV HOST_METRICS_POLLER_INTERVAL_SECONDS=300
ENV HOST_METRICS_POLLER_SCHEDULER_ENABLED=true
ENV HOST_METRICS_POLLER_SSH_TIMEOUT=5
ENV HOST_METRICS_POLLER_MAX_WORKERS=10

EXPOSE 5000

CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:5000 --workers ${GUNICORN_WORKERS:-1} --threads ${GUNICORN_THREADS:-4} --timeout ${GUNICORN_TIMEOUT:-120} run:app"]
