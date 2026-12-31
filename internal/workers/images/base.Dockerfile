ARG BASE
FROM ${BASE}
USER root
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update -qq; \
    apt-get install -y -qq --no-install-recommends ca-certificates git procps python3 ripgrep >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd -g 10001 agent; \
    useradd -u 10001 -g 10001 -d /home/agent -s /bin/bash -M agent; \
    install -d -o 10001 -g 10001 -m 0700 /home/agent /workspace
