FROM library/python:3.11-alpine@sha256:7fbad8e4652eae0186429a6f26cf5b23e27e8c6fd7ac4d0cfd7a6988cdeea1e1 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN apk add --no-cache --upgrade zlib=1.4-r0 krb5-libs=1.22.3-r0
COPY deploy/docker/requirements-linux.lock /app/deploy/docker/requirements-linux.lock
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /app/deploy/docker/requirements-linux.lock \
    && python -m pip check \
    && python -m pip uninstall --yes pip setuptools wheel
COPY market /app/market
COPY nginx /app/nginx
COPY demo-photos /app/demo-photos
COPY seed.py /app/seed.py
COPY manage.py /app/manage.py
COPY deploy /app/deploy
COPY openapi.json /app/openapi.json
USER 10101:10101
ENTRYPOINT ["python", "-m", "deploy.docker.application"]
CMD ["marketplace"]

FROM runtime AS verification
USER 0:0
RUN python -m ensurepip --upgrade
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /app/deploy/docker/requirements-linux-test.lock
COPY tests /app/tests
COPY pytest.ini /app/pytest.ini
COPY docker.py compose.yaml .dockerignore /app/
COPY evidence/docker-provenance.json /app/evidence/docker-provenance.json
USER 10101:10101
ENTRYPOINT ["python", "-m", "pytest"]
