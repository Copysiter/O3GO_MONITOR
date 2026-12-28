FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home o3go_monitor \
    && mkdir /data && chown o3go_monitor:o3go_monitor /data

COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock
COPY o3go_monitor ./o3go_monitor
COPY config ./config

USER 10001:10001
ENTRYPOINT ["python", "-m", "o3go_monitor"]
CMD ["run"]
