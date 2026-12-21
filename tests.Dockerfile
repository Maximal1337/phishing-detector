# The Python test runner: the pytest suites, the detector service tests and the HTTP contract suite.
# Build context: the repository root. Used only through compose.test.yml and scripts/contract.sh.
FROM python:3.13.18-slim@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# The detector's lock (Flask, gunicorn) and the dev lock (pytest), both with hashes; wheels only.
COPY detector_service/requirements.lock detector_service/requirements.lock
COPY requirements-dev.lock ./
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r detector_service/requirements.lock \
    -r requirements-dev.lock

COPY pytest.ini ./
COPY phishing_detector/ phishing_detector/
COPY detector_service/ detector_service/
COPY samples/ samples/
COPY scripts/ scripts/
COPY tests/ tests/
COPY contract_tests/ contract_tests/
# The Werkzeug case file, which the drift check regenerates with the real Werkzeug (the detector's lock installs it).
COPY backend/src/test/resources/phishdet/web/multipart/werkzeug-cases.json backend/src/test/resources/phishdet/web/multipart/

# /results holds the differential run's recordings (a compose volume, created owned by this user).
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin runner && mkdir /results && chown 10001 /results
USER 10001

CMD ["python", "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider"]
