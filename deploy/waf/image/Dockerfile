# check=skip=InvalidDefaultArgInFrom
# Ployrix's web application firewall: the
# OWASP CRS project's Coraza + Caddy image, run as one container per Docker
# host behind Traefik. Ployrix loads its whole configuration through Caddy's
# admin API on a Unix socket; nothing in this image reads environment
# variables or templates, and the image's own /entrypoint.sh is not used.
#
#   BASE  ghcr.io/coreruleset/coraza-crs@sha256:<multi-arch index digest>
#
# Every Docker host builds this file the first time a domain turns the
# firewall on; nothing is fetched at run time. Changing this file, base.conf,
# boot.json, boot-tcp.json or plugins/ changes waf_image::FINGERPRINT: bump
# waf_image::REV with it.
ARG BASE
# hadolint ignore=DL3006
FROM ${BASE}

USER root
# The image's caddy binary carries a file capability (cap_net_bind_service).
# Ployrix runs the container with no-new-privileges and every capability
# dropped, and the kernel refuses to exec such a file then. A copy has no
# extended attributes; the WAF listens on ports above 1024 and needs none.
RUN cp /usr/bin/caddy /usr/bin/caddy.copy \
    && mv /usr/bin/caddy.copy /usr/bin/caddy \
    && chmod 0755 /usr/bin/caddy
COPY base.conf boot.json boot-tcp.json /etc/ployrix-waf/
COPY plugins/ /etc/ployrix-waf/plugins/
RUN chmod -R a+rX,go-w /etc/ployrix-waf
USER caddy

# Caddy cleans its storage directory at start; the root file system is
# read-only, so both point into the tmpfs Ployrix mounts on /tmp.
ENV XDG_DATA_HOME=/tmp/caddy-data XDG_CONFIG_HOME=/tmp/caddy-config
LABEL dev.ployrix.role=waf
ENTRYPOINT ["caddy"]
CMD ["run", "--config", "/etc/ployrix-waf/boot.json"]
