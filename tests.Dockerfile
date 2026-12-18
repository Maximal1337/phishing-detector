# The Python test runner (phase 1): the existing pytest suites, the detector service tests and the HTTP contract suite.
# Build context: the repository root. Used only through compose.test.yml and scripts/contract.sh.
FROM python:3.13.18-slim@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# main's lock (the web app's packages, for its tests) and the dev lock (pytest), both with hashes; wheels only.
COPY requirements.lock requirements-dev.lock ./
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.lock -r requirements-dev.lock

COPY pytest.ini ./
COPY phishing_detector/ phishing_detector/
COPY webapp/ webapp/
COPY detector_service/ detector_service/
COPY samples/ samples/
COPY scripts/ scripts/
COPY tests/ tests/
COPY contract_tests/ contract_tests/
# Read by two tests: the README's table of intended differences, and the Werkzeug case file that the drift check
# regenerates with the real Werkzeug (main's lock installs it above).
COPY README.md ./
COPY backend/src/test/resources/phishdet/web/multipart/werkzeug-cases.json backend/src/test/resources/phishdet/web/multipart/

# /results holds the differential run's recordings (a compose volume, created owned by this user).
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin runner && mkdir /results && chown 10001 /results
USER 10001

CMD ["python", "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider"]
