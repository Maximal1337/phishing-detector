# The local stand-in for Amazon Cognito: moto in server mode, with sessions.py for what moto lacks (README, "The
# stand-in for Cognito"). Build context: standin/. Used only by docker-compose.yml and compose.test.yml, on the
# internal network idp; never shipped. Its signing key is moto's public test key.
FROM python:3.13.18-slim@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MOTO_COGNITO_IDP_USER_POOL_ID_STRATEGY=HASH \
    MOTO_COGNITO_IDP_USER_POOL_CLIENT_ID_STRATEGY=HASH \
    AWS_CONFIG_FILE=/dev/null \
    AWS_SHARED_CREDENTIALS_FILE=/dev/null

WORKDIR /standin
# moto, Flask and Flask-CORS with every dependency, each pinned with its hashes; wheels only.
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes --no-deps --only-binary :all: -r requirements.lock

COPY sessions.py start.py ./
USER 10001
EXPOSE 5000
CMD ["python", "-I", "start.py"]
