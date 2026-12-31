FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bpftrace \
 && rm -rf /var/lib/apt/lists/* \
 && bpftrace --version | grep -q '^bpftrace v0\.23\.'
RUN echo @PROGRAM@ | base64 -d > /observer.bt \
 && echo @ENTRYPOINT@ | base64 -d > /observe \
 && chmod 0555 /observe && chmod 0444 /observer.bt
ENTRYPOINT ["/observe"]
