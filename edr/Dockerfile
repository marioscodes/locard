FROM python:3.11-slim

WORKDIR /app

# Non-root uid 1000 must match agent-sim for unprivileged /proc polling (S1 experiment A).
# /var/lib/sentinel-edr holds persisted state.json; /out is the mountpoint for Tracee's volume.
RUN groupadd -g 1000 sentinel \
    && useradd -u 1000 -g 1000 -m -s /bin/bash sentinel \
    && mkdir -p /var/lib/sentinel-edr /out \
    && chown 1000:1000 /var/lib/sentinel-edr

COPY edr/sentinel_edr ./sentinel_edr
COPY edr/config ./config
# Build the demo overlay by copying base config first, then overlaying differing files (E74).
COPY edr/config ./demo/config
COPY edr/demo/config ./demo/config
# E171: opt-in freeze overlay = the demo overlay plus response.toml with freeze = true.
COPY edr/config ./demo/config-freeze
COPY edr/demo/config ./demo/config-freeze
COPY edr/demo/config-freeze ./demo/config-freeze
COPY eval/edr/samples/claude-taint-sample.ndjson ./demo/replay/claude-taint-sample.ndjson
COPY edr/tools/fakeai.py ./tools/fakeai.py
COPY edr/tools/fakeai_responses ./tools/fakeai_responses

# Standard library only (E8): run directly from /app without installing third-party packages.
ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    SENTINEL_EDR_CONFIG=/app/demo/config

USER 1000:1000

CMD ["python3", "-m", "sentinel_edr", "run", "--source", "replay", "--input-path", "/app/demo/replay/claude-taint-sample.ndjson", "--server-url", "http://server:8080"]
