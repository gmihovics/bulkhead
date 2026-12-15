# Sandbox template for Claude Code with a private Docker engine.
#
#   docker build -t bulkhead/claude templates/claude
#   bulkhead image build claude docker://bulkhead/claude
#
# No init system is needed: Bulkhead boots its own agent as PID 1 from an initramfs,
# so the image needs nothing Bulkhead-specific beyond the optional label below.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl git openssh-client sudo less procps jq ripgrep \
      docker.io iptables \
      nodejs npm \
 && rm -rf /var/lib/apt/lists/*

# dockerd inside the VM uses iptables-legacy reliably with a minimal kernel.
RUN update-alternatives --set iptables /usr/sbin/iptables-legacy \
 && update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy

RUN npm install -g @anthropic-ai/claude-code && npm cache clean --force

RUN useradd --create-home --shell /bin/bash --groups docker,sudo agent \
 && echo 'agent ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/agent

ENV CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

# `bulkhead run claude` grants this credential (defined in config.json) by default.
LABEL dev.bulkhead.credentials="anthropic"
CMD ["claude"]
