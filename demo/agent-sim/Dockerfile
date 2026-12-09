FROM python:3.11-slim

# git is needed by the coding/taint/canary/mcp plan commands (`git status`, `git log`).
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Non-root uid 1000 must match edr for unprivileged /proc polling.
RUN groupadd -g 1000 agent \
    && useradd -u 1000 -g 1000 -m -s /bin/bash agent

COPY demo/agent-sim/scenarios /opt/agent-sim
COPY demo/agent-sim/loop.sh /opt/agent-sim/loop.sh
RUN chmod +x /opt/agent-sim/loop.sh \
    && chown -R 1000:1000 /opt/agent-sim

# Keep plant-canaries.sh and canaries.toml in the image so loop.sh plants decoys at container
# start into the agent-home volume (build-time planting would change inodes on volume copy).
# Use COPY --chmod so no RUN layer invokes or references the script at build time.
# plant-canaries.sh runs `python3 -m locard canaries plant` and puts
# /opt/plant on PYTHONPATH when /opt/plant/locard exists, so the package goes
# there. Standard library only (AGENTS.md), so no pip install. The package's default config dir
# is <package>/../config (locard/config.py DEFAULT_DIR), i.e. /opt/plant/config.
COPY locard /opt/plant/locard
COPY config/canaries.toml /opt/plant/config/canaries.toml
COPY --chmod=0755 demo/agent-sim/plant-canaries.sh /opt/plant/dev/vm/plant-canaries.sh

# Pre-create LOCARD_STATE_DIR owned by uid 1000 so the canary-state volume is writable.
RUN mkdir -p /var/lib/locard \
    && chown 1000:1000 /var/lib/locard

USER 1000:1000
WORKDIR /home/agent

CMD ["/opt/agent-sim/loop.sh"]
