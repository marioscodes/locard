# Sensor wire schemas

Each JSON Schema uses draft 2020-12 and describes a complete JSON payload.

| Schema | Payload |
| --- | --- |
| `event.schema.json` | One detection with its process chain, evidence, and `action_taken` (`logged`, `blocked`, `blocked_partial`, `block_refused`, or `block_failed`). |
| [events-batch.schema.json](events-batch.schema.json) | Array of 1–50 events sent to `POST /api/events`. |
| `events-batch-response.schema.json` | Accepted and duplicate counts, plus the list of rejected events. |
| [register-request.schema.json](register-request.schema.json) | Host and sensor metadata sent to `POST /api/agents/register`, including `schema_version` 2, the selected collector, and the kernel release. A nonblank `LOCARD_ENROLL_CODE` adds `enroll_code` (P6). |
| `register-response.schema.json` | Agent ID, credentials, and policy version saved by the sensor. |
| `heartbeat.schema.json` | Status, timestamp, queue depth, and cumulative health counters sent to the heartbeat endpoint. |
| `heartbeat-response.schema.json` | Policy version returned by the heartbeat endpoint. |
| `policy.schema.json` | Effective policy version, `monitor` or `block` mode, and AI tool domains read by the sensor. |
| [sensor-record.schema.json](sensor-record.schema.json) | **Local-only** tagged-union NDJSON record emitted by `locard-sensor` to stdout or a mode-0600 Unix socket (`v=1`, native 64-bit JSON integers, never sent over the network). |

Outgoing payloads are strict and reject unknown fields. Incoming payloads describe
the fields the sensor reads and accept additional fields as the server evolves.
No field carries file contents, prompts or environment values captured from
monitored processes.

For the run command's output, process names in event fields and evidence use
the allowlist in [wire_identities.toml](../config/wire_identities.toml) (P5).
Unlisted names use keyed hashes when a deployment key is configured, or
placeholders otherwise. A known prefix can stay readable.

`examples/` has one sample per schema. Pytest validates the samples and resolves
schema references locally using the IDs under `https://locard.example/schema/`.
