# Locard JSON Schemas

This directory defines the JSON schemas for Locard's detection events and local eBPF sensor records.

| Schema | Purpose | Example |
|---|---|---|
| [`event.schema.json`](event.schema.json) | Detection event NDJSON emitted by `locard run` (`locard replay` prints a per-file summary instead, or one JSON object per file with `--json`) | [`examples/event.json`](examples/event.json) |
| [`sensor-record.schema.json`](sensor-record.schema.json) | Local-only eBPF telemetry NDJSON emitted by `locard-sensor` | [`examples/sensor-record.json`](examples/sensor-record.json) |

All schemas target JSON Schema draft 2020-12 and are validated in `tests/test_schema.py` and `tests/test_sensor_reader.py`.
