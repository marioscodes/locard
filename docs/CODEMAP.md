# EDR sensor code map

The sensor turns Linux process, file and network activity into detection events. The code lives in `locard/`. See [DECISIONS.md](DECISIONS.md) and [RATIONALE.md](RATIONALE.md) for the design decisions.

## From input to output

1. `__main__.py` resolves settings through `settings.py`. For sensor settings, flags take precedence over environment variables, then `sensor.toml`, then defaults.
2. The run command selects Tracee, `/proc` with inotify, or a paced replay. Tracee and replay turn NDJSON into the records in `events.py`. The source wrapper reorders events and filters the sensor's own PID.
3. `runner.run()` feeds events to the pipeline and advances it on ticks. `Pipeline.feed()` updates the process tree, records DNS answers and checks for enrollment. It then checks canary opens, sensitive-file exposures and the configured detectors. Canaries can fire outside enrolled trees. A canary file open skips the sensitive-file check.
4. `Ledger.add()` combines configured findings for an enrolled tree. Their evidence decays over time. Reaching the threshold can produce an `agent_detected` event. Canary touches, sensitive-file exposures and model loads can also produce their own events.
5. The pipeline formats findings using the wire format in [schema/](../schema/). For the run command, P5 keeps the names listed in [wire_identities.toml](../config/wire_identities.toml) readable. Other names use a keyed hash when a deployment key is configured and a placeholder otherwise. A known prefix can stay readable. This applies to process chains and to process names written into evidence. Detection still uses local identities.
6. `Pipeline.tick()` closes detector windows and periodically prunes exited processes and their associated state. In dry-run mode the runner prints one JSON line per detection and the policy stays in `monitor`. Otherwise the runner registers, fetches policy as applicable and flushes queued events to a compatible server. After a long outage, collection and policy checks can pause while the queue drains (B33).

The offline replay command prints a summary. The TUI displays enrolled trees, detector evidence and emitted events. In replay mode, both commands use `replaying.py` to build the pipeline and advance the recording clock, and the TUI calls `Pipeline.snapshot()`. In attach mode, the TUI reads snapshots and payloads from the sensor's Unix socket. The live run command's replay source is paced and rebases timestamps to the current time. See [docs/usage.md](usage.md) for ways to run each mode.

## Modules

Paths in this table are relative to `locard/`.

| File | Job | Main names |
|---|---|---|
| `__main__.py` | Dispatch run, replay, tui, canaries and thaw. Wire the source and pipeline for the run command. | `main()` |
| `settings.py` | Resolve sensor settings from flags, environment, TOML and defaults. | `resolve_settings()`, `load_settings()` |
| `config.py` | Locate rule files in the configured directory or bundled config and validate sourced TOML tables. | `config_path()`, `read_sourced_table()`, `read_sourced_number()` |
| `_io.py`, `_paths.py`, `_procfs.py` | Internal helpers for atomic file writes, path/label normalisation, and `/proc` parsing shared across modules. | `write_atomic()`, `normalize_path()`, `parse_stat_text()` |
| `events.py` | Define the records shared by event sources and the pipeline. | `ProcKey`, `Fork`, `Exec`, `Exit`, `FileOpen`, `Connect`, `Dns`, `EnvKey` |
| `reader.py` | Parse Tracee lines, count malformed input and sort offline recordings. | `parse_event()`, `parse_lines()`, `replay()` |
| `sensor_reader.py` | Parse local `locard-sensor` NDJSON records into `events.py` types, track cumulative drop stats and sort replays by `(ts_boot_ns, seq)`. | `SensorReadStats`, `parse_sensor_lines()`, `replay_sensor()` |
| `sources.py` | Select a source, stream Tracee or paced replay input, reorder events and filter PIDs. | `pick_source()`, `tracee_source()`, `replay_source()`, `reorder()`, `drop_pids()` |
| `procsource.py` | Poll `/proc`, watch files with inotify and seed addresses for AI domains. | `proc_source()`, `InotifyCanaryWatch`, `seed_ai_domains()` |
| `tree.py` | Track processes by PID and start time, keep parent links and derive identities from execs. | `ProcessTree.apply()`, `ProcessTree.chain()`, `ProcessTree.prune()`, `identity()` |
| `netmap.py` | Attribute observed DNS answers to the process that received them. Include sensor-seeded addresses in lookups. | `NetMap.apply()`, `NetMap.names_for()`, `NetMap.seed()` |
| `enroll.py` | Match AI signals and track which processes belong to each enrolled tree. | `Enrollment.observe()`, `Enrollment.root_of()`, `AiSignalRules` |
| `behaviour.py` | Optionally enroll from workspace activity, retain recent events for scoring, and corroborate loop findings. | `Behaviour`, `LoopContext`, `WorkspaceEvidence`, `file_key()`, `load_behaviour()` |
| `canary.py` | Match watched decoy opens and report a label. Apply the allowlist outside enrolled trees. | `load_canary_rules()`, `CanaryWatch.observe()` |
| `canaries_admin.py` | Plant, list and remove decoys tracked in a manifest. | `plant_canaries()`, `list_canaries()`, `remove_canaries()` |
| `detectors/base.py` | Define the detector interface and its finding record. | `Detector`, `Finding` |
| `detectors/taint.py` | Link sensitive file access with an AI connection in the same enrolled tree. | `TaintWatch.observe()`, `load_sensitive_rules()` |
| `detectors/agent_loop.py` | Run CUSUM on counts of new processes per window in enrolled trees. | `AgentLoopDetector`, `load_agent_loop_config()` |
| `detectors/lineage.py` | Score unusual parent-child identities with an optional fitted model. | `LineageDetector`, `LineageModel` |
| `stats.py` | Provide median, median absolute deviation, robust z-score, CUSUM and Wilson interval math. | `median()`, `mad()`, `robust_z()`, `cusum_step()`, `wilson_interval()` |
| `fusion.py` | Keep a per-tree ledger and turn enough decayed evidence into a detection. | `Ledger.add()`, `Ledger.evidence()`, `load_fusion_config()` |
| `pipeline.py` | Coordinate the tree, enrollment, detectors, fusion and event building. Keep recent activity per enrolled root for local snapshots. Live callers can provide callbacks for model-header reads and response. | `Pipeline.feed()`, `Pipeline.tick()`, `Pipeline.snapshot()`, `default_detectors()` |
| `wire_names.py` | Load the reporting allowlist and deployment key. Produce report-safe names. | `load_known()`, `load_key()`, `pseudonymise()` |
| `report.py` | Build event payloads and check their field limits. | `build_event()`, `Evidence` |
| `runner.py` | Drive the sensor loop, update policy, send heartbeats and log health. | `run()`, `PolicyState` |
| `client.py` | Register, read policy, send heartbeats and flush queued event batches with backoff after failures. | `registration_info()`, `ServerClient`, `EventQueue.flush()` |
| `response.py` | Freeze eligible processes when the live policy and local config allow it. Track them for thaw. | `Freezer.freeze()`, `Freezer.thaw_all()` |
| `replaying.py` | Build the offline pipeline and turn sorted input into event and tick steps. | `replay_pipeline()`, `iter_replay()` |
| `snapshot.py` | Hold read-only copies of enrolled trees, evidence, loop state, local activity and counters. Escape and bound activity strings for display. | `Snapshot`, `RootSnapshot`, `NodeSnapshot`, `ActivityItem`, `escape_unsafe_text()`, `sanitise_activity_text()` |
| `tui_frame.py` | Encode and validate JSON lines carrying live TUI snapshots with local activity, payloads and drop counts. | `Frame`, `FrameError`, `encode_frame()`, `decode_frame()` |
| `tui_socket.py` | Serve live frames to same-UID Unix socket clients with non-blocking sends and bounded backlogs. | `TuiServer`, `TuiServer.publish()`, `TuiSocketError` |
| `tui/app.py`, `tui/views.py`, `tui/tui.tcss` | Pace and seek replay or read live frames on a worker thread. Render the agent tree, evidence, activity and Sent log with display-safe text. Handle selection, search, details, filtering, clipboard export and replay-only simulation controls. Scale and animate the display. | `LocardApp`, `RowAnimations`, `agents_text()`, `evidence_text()`, `feed_row()`, `display_safe()` |

## Configuration and tools

The rule files in `config/` cover AI signals and domains, decoys, sensitive file rules, process identities, wire identities and detector settings.

[tools/scenarios.py](../tools/scenarios.py) runs labelled batches in the dev VM. [tools/fakeai.py](../tools/fakeai.py) serves canned AI replies for recordings. [tools/evaluate.py](../tools/evaluate.py) assigns splits and scores recordings. [tools/score_of_record.py](../tools/score_of_record.py) checks frozen config hashes and applies the pre-registered ship rule. [tools/check_bpf_helpers.py](../tools/check_bpf_helpers.py) enforces the observe-only BPF helper allowlist on compiled `.bpf.o` objects under `sensor/bpf/`. The broad AI-loop labels are listed in [eval/LABELS.md](../eval/LABELS.md).
