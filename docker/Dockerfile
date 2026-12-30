FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-client \
        sshpass \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir ansible-core segno

WORKDIR /work
ENTRYPOINT ["bash", "/work/scripts/deploy.sh"]
