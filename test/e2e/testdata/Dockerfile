# Minimal image for the end-to-end suite: shell, curl, and a Docker engine.
# Changing this file changes its hash, which triggers a rebuild on the next run.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl docker.io iptables \
 && rm -rf /var/lib/apt/lists/* \
 && update-alternatives --set iptables /usr/sbin/iptables-legacy \
 && update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy \
 && useradd --create-home --shell /bin/bash tester

ENV E2E_IMAGE_ENV=from-image
