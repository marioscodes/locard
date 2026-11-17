FROM python:3.11-slim

# git is needed by the coding/taint/canary/mcp plan commands (`git status`, `git log`).
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Non-root uid 1000 must match edr for unprivileged /proc polling (S1 experiment A).
RUN groupadd -g 1000 agent \
    && useradd -u 1000 -g 1000 -m -s /bin/bash agent

COPY eval/edr/scenarios/agent/agent-sim /opt/agent-sim
COPY edr/demo/agent-sim/loop.sh /opt/agent-sim/loop.sh
RUN chmod +x /opt/agent-sim/loop.sh \
    && chown -R 1000:1000 /opt/agent-sim

# Keep plant-canaries.sh and canaries.toml in the image so loop.sh plants decoys at container
# start into the agent-home volume (E124: build-time planting changes inodes on volume copy).
# Use COPY --chmod so no RUN layer invokes or references the script at build time.
# T44: plant-canaries.sh runs `python3 -m sentinel_edr canaries plant` (T42) and puts
# /opt/plant/edr on PYTHONPATH when /opt/plant/edr/sentinel_edr exists, so the package goes
# there. Standard library only (AGENTS.md), so no pip install. The package's default config dir
# is <package>/../config (sentinel_edr/config.py DEFAULT_DIR), i.e. /opt/plant/edr/config.
COPY edr/sentinel_edr /opt/plant/edr/sentinel_edr
COPY edr/config/canaries.toml /opt/plant/edr/config/canaries.toml
COPY --chmod=0755 dev/vm/plant-canaries.sh /opt/plant/dev/vm/plant-canaries.sh

# Pre-create SENTINEL_EDR_STATE_DIR owned by uid 1000 so the canary-state volume is writable (E124).
RUN mkdir -p /var/lib/sentinel-edr \
    && chown 1000:1000 /var/lib/sentinel-edr

USER 1000:1000
WORKDIR /home/agent

CMD ["/opt/agent-sim/loop.sh"]
