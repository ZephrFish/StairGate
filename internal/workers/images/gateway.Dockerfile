ARG CERTS
FROM ${CERTS} AS certs
FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY stairgate-gateway /stairgate-gateway
USER 10002:10002
ENTRYPOINT ["/stairgate-gateway"]
