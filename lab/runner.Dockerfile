# In-cluster evaluation runner (M5e, incident #22): the lab's own tools (lab/, src/, data/)
# in an image, so the regression gate runs next to the servers instead of through
# port-forwards. Same base, same rules as the server image: pinned by digest, every
# dependency from lab/runner.lock.txt with hashes enforced and wheels only, non-root.
# Holds no secrets: lab/.env and the Keycloak client secrets are mounted at run time from a
# Kubernetes Secret (.dockerignore keeps them out of the build).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ARG SAW_COMMIT=unknown
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src HOME=/tmp SAW_COMMIT=${SAW_COMMIT}
RUN useradd --system --uid 10001 --no-create-home app
COPY lab/runner.lock.txt /tmp/runner.lock.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/runner.lock.txt \
    && rm /tmp/runner.lock.txt
WORKDIR /app
COPY src/ /app/src/
COPY lab/ /app/lab/
COPY data/ /app/data/
COPY policy/ /app/policy/
COPY k8s/eks.lock.json /app/k8s/eks.lock.json
USER 10001
ENTRYPOINT ["python"]
CMD ["lab/gate.py"]
