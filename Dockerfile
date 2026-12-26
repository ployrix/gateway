# Ployrix Gateway runtime image. The binary is a static musl build made by
# scripts/build-image.sh (inside the pinned Rust release toolchain image), so the
# image holds nothing but the binary and the public CA bundle: no shell,
# no package manager.
FROM scratch
ARG TARGETARCH
# Where the binaries are: `dist`, or another folder of the same layout (the
# image with the Kubernetes controller).
ARG DIST=dist
# The mode is set here, not taken from dist/: in the release workflow the
# binary arrives through an artifact download, which drops the execute bit
# (the 0.1.0-beta.1 image could not start). Not on the CA bundle below:
# --chmod also gives the folders COPY creates (/etc, /etc/ssl) that mode.
COPY --chmod=0555 ${DIST}/${TARGETARCH}/ployrix-gateway /ployrix-gateway
# Public CAs for ACME and outbound TLS (from the toolchain image).
COPY ${DIST}/${TARGETARCH}/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# The state directory, owned by the gateway's user: a volume mounted here
# starts with that owner.
COPY --chown=65532:65532 --chmod=0700 ${DIST}/${TARGETARCH}/state /var/lib/ployrix-gateway
# Unprivileged; give the container NET_BIND_SERVICE for ports below 1024.
USER 65532:65532
ENV MIMALLOC_PURGE_DELAY=50
# The user has no home: quick mode (`--proxy`) keeps its ACME account and
# certificates in the state directory without `--state-dir`.
ENV HOME=/var/lib/ployrix-gateway STATE_DIRECTORY=/var/lib/ployrix-gateway
EXPOSE 80 443 443/udp
# The image holds the gateway and nothing else (no shell, no HTTP client),
# so the gateway probes itself: `--healthcheck` asks the admin API of the
# running gateway for /healthz (default 127.0.0.1:9901, the address of the
# CMD below) and exits 0 or 1. A container started with another --admin
# address, --admin-socket only or --admin off needs its own healthcheck
# (docs/DOCKER.md, "Health checks").
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/ployrix-gateway", "--healthcheck"]
ENTRYPOINT ["/ployrix-gateway"]
CMD ["--config", "/etc/ployrix-gateway/gateway.json", "--state-dir", "/var/lib/ployrix-gateway", "--admin", "127.0.0.1:9901"]
