USER root
RUN find / -xdev -type f -perm /6000 -exec chmod a-s {} +
COPY stairgate-worker /usr/local/bin/stairgate-worker
HEALTHCHECK NONE
WORKDIR /workspace
USER 10001:10001
ENTRYPOINT []
CMD []
