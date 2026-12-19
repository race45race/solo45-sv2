# The Solo45SV2 dashboard: the Solo45 dashboard (https://github.com/race45race/solo45), reading only this pool.
FROM python:3.13-slim

# only the standard library, plus tzdata: the slim image has no time zones
RUN pip install --no-cache-dir tzdata==2025.2

WORKDIR /app
COPY . /app/
RUN python -m compileall -q /app

# MALLOC_ARENA_MAX: two glibc memory pools, so the many threads' freed memory is reused
ENV PYTHONUNBUFFERED=1 MALLOC_ARENA_MAX=2 SOLO45_APP_NAME=Solo45SV2 SOLO45_STRATUM_PORT=3347 SOLO45_OWN_PORTS=34255
EXPOSE 8099
CMD ["python", "/app/server.py"]
