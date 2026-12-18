# The detector service image (phase 1). Build context: the repository root.
#   docker build -f detector_service/Dockerfile -t phishdet-detector .
# Base: main's Python image, by the same digest as the root Dockerfile.
FROM python:3.13.18-slim@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Flask, gunicorn and their dependencies only (main's lock entries); wheels only, nothing is built.
COPY detector_service/requirements.lock detector_service/requirements.lock
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r detector_service/requirements.lock

COPY phishing_detector/ phishing_detector/
COPY detector_service/__init__.py detector_service/gunicorn_conf.py detector_service/

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
USER 10001

EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status != 200)"]

CMD ["gunicorn", "--config", "python:detector_service.gunicorn_conf", "detector_service:create_app()"]
