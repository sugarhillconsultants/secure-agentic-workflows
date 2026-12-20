# MCP servers for the lab (M1c-2). Base image pinned by digest (lab/images.lock.json);
# every Python dependency installed from lab/servers.lock.txt with hashes enforced and wheels
# only (no source builds). Runs as a non-root user.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src
RUN useradd --system --uid 10001 --no-create-home app
COPY lab/servers.lock.txt /tmp/servers.lock.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/servers.lock.txt \
    && rm /tmp/servers.lock.txt
COPY src/ /app/src/
# Synthetic patients the FHIR server seeds into the lab's FHIR store (M4a).
COPY data/patients.json /app/data/patients.json
USER 10001
EXPOSE 8000
ENTRYPOINT ["python", "-m", "saw.servers"]
