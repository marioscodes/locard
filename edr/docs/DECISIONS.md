# EDR decisions

This is the curated record of sensor decisions. The dated originals from the hackathon week (14–20 Nov 2026) are in git history.

## Process tree

| ID | Decision | Why |
|---|---|---|
| E3 | Identify a process by PID and start time, as `ProcKey(pid, start_ns)`. | PIDs are reused. |
| E4 | Keep the parent at spawn. | Linux can reparent orphans to init or a subreaper. |
| E5 | Keep a small node for every process. Allocate per-detector state for enrolled trees. | An AI signal may arrive after the ancestors and children already exist. |
| E6 | Thread forks create no process node. Thread exits leave the process live. | The original smoke recording contained 41 thread forks out of 103 and 25 thread exits out of 97, as recorded with this decision. |
| E11 | A child inherits the parent's identity at fork until it execs. | Workers and subshells share the parent's baseline. |
| E12 | Each chain entry uses the parent's identity when it spawned the next process. | A later exec must leave recorded ancestry intact. |
| E13 | The tree expects time-ordered input. Events for unknown processes create orphans. | A recording can start mid-session. |
| E14 | Keep an orphan's event PPID as a hint and leave its parent unset. Startup ancestry from pre-existing processes remains B4. | The PPID may reflect reparenting (E4). |
| E15 | Look up events in the PID-to-process-key map. Use Tracee's `entity_id` as a diagnostic. | One live process holds a PID. A late event around PID reuse can still be attributed incorrectly (B3). |
| E16 | Use a 60-second default grace period and retain exited processes with live descendants, as in [tree.py](../locard/tree.py). | Detectors still need the chain. The grace period was chosen by judgement (B2). |
| E19 | Keep the 16 identities nearest the subject in a wire process chain, as bounded by [the event schema](../schema/event.schema.json). | The near end holds the agent and its actions. The schema has no truncation marker (B1). |
| E35 | Keep exited keys in the PID map until reuse or prune. Update existing nodes in place. Use safe `comm` for an orphan and treat a later main-thread start as reuse. Count entity mismatches, late events, midstream orphans for seen PIDs and reuse. Process forks return the child, thread forks return nothing, and other events return the event's node. | Repeated whole-process exits produced 9 false orphans and overwrote 4 nodes in the original 8 recordings. Keeping the map entry eliminated both in that sample. Worker threads can have later starts. E130 refines the late-event threshold. Decided 15 Nov 2026. |
| E71 | Raise `KeyError` for an unknown key in ancestry, descendant and chain lookups. | Callers pass keys they hold. A missing key signals a bug. Decided 15 Nov 2026. |
| E80 | Prune eligible subtrees bottom-up. At the grace boundary, clear a PID mapping only if it still points at the removed key. Return the removed keys. | The pipeline uses those keys to forget detector state. |
| E130 | Allow a thread exit up to 25 ms after its process exit. Keep 10 ms for other events in [tree.py](../locard/tree.py). | Original Claude and Copilot runs had thread exits 11.2–11.8 ms late. The new allowance was about twice the largest measured delay. Decided 17 Nov 2026. |

## Identity

| ID | Decision | Why |
|---|---|---|
| E9 | Use a binary name or an interpreter plus a script or module identity. | Lineage and baselines group observations by identity. |
| E17 | Inline code and interactive sessions use the bare interpreter identity. | Inline code has no stable name. Child execs show commands that actually start. |
| E18 | Keep interpreter rules in [identity.toml](../config/identity.toml). The original families were Python, Node, Bash, sh, dash, zsh, Perl, Ruby, Bun and Deno. | The list covers the expected tools and can grow with recordings (B6). |
| E20 | Anchor identity to the executable pathname when available. Keep Python's major version and strip trailing version digits and dots from the other configured interpreter names. | The caller controls argv. A1-1 tracks the path fallback when the executable is unreadable. |
| E21 | Superseded by E32: strip only known script suffixes. |  |
| E22 | Use bare interpreter names for configured inline-code flags. Treat attached flag values as part of the argument and stop parsing options at `--`. | Use the same identity rule across interpreters (E17). |
| E23 | Prioritise safe filename characters and bounds, then the bare interpreter when unsure, then precision for common tools. Put rules and fitted constants in data files with sources. On the wire, [wire_identities.toml](../config/wire_identities.toml) defines approved names and prefixes. An unlisted identity becomes a keyed hash of the full name or a placeholder. An approved prefix can stay readable (P5). | Identity groups lineage and baselines and can appear on the wire. Wrong or overly detailed labels have privacy and false-alarm costs. |
| E27 | Treat the resolved interpreter as the executable for a directly run shebang script. The Sun 15 probe saw the rewritten argv, preserved a shebang option and saw two execs in one PID when the shebang used `env`. | The original shebang recording explains why the interpreter's script argument matters for identity. |
| E32 | Strip only known script suffixes and require one for a relative script path. Keep a Python module name whole after `-m`. | This avoids treating dotted flags and module paths as scripts. Decided 15 Nov 2026. |
| E36 | Reject unsafe binary names as unknown. Use configured value-taking short flags, including inside bundles. Stdin passed as a lone dash gives the bare interpreter. | The flag list stays in data and the scan errs toward a coarse identity. Decided 15 Nov 2026. |
| E52 | Handle a version-named executable under a tool's versions directory and configured multi-call binaries. The basename from argv can qualify a multi-call identity such as `claude:rg`. | The recorded native install used a versioned executable and the same executable for ripgrep (E49). Decided 15 Nov 2026. |

## Sources

| ID | Decision | Why |
|---|---|---|
| E1 | Pin Tracee 0.24.1 in [edr/compose.yaml](../compose.yaml) and capture the event set in [policy.yaml](../tracee/policy.yaml) without detector filters. | Tracee fields change across releases. Filtering in Python keeps recordings reusable. |
| E2 | Normalize Tracee into [events.py](../locard/events.py), using integer Unix nanoseconds for event times. | The tree and detectors share one input format. |
| E7 | Sort offline replay by event time. | The original smoke recording showed up to about 4 ms of cross-CPU reordering. |
| E79 | Superseded by E88: use Tracee, scoped proc polling or replay. | Decided 15 Nov 2026. |
| E82 | Count all non-empty Tracee input lines. Poll regular files at EOF in follow mode. Separate rebased replay passes by 1 second and preserve the executable's file change time in [sources.py](../locard/sources.py). | Regular files are always ready to select. Executable change time is file metadata. |
| E83 | Wait for a pipe or FIFO before reading and stop at EOF. Follow regular files by polling EOF. Cap the reorder buffer at 50,000 events in [sources.py](../locard/sources.py) and count early emissions. | This avoids blocking on idle pipes, spinning at regular-file EOF and unlimited buffering. |
| E87 | Run live replay in real time rebased to the current clock. Offline replay uses event time. | Live ticks use the wall clock. Past-dated events would prune or close windows too early. |
| E102 | Count unreadable proc entries. Choose the source before opening it. Keep sensor-seeded DNS names separate and turn inotify hits into normalized file events. | The pipeline reuses its canary handling and needs no fabricated DNS answers. |
| E111 | Derive fork and exec times from proc start ticks plus boot time, clamp them to the poll interval and sort each poll. Auto proc selection requires the configured PID 1 name. Extract only configured environment key names. | Poll time alone loses burst timing. The scope check avoids accidental host-wide polling. |
| E114 | Require an explicit PID 1 name for auto proc selection. On PID reuse put the old exit before the new fork. Keep Tracee and replay inputs separate for auto selection. | A source must qualify on its own and process reuse must stay ordered. |
| E115 | An unreadable UID is unknown (`None`). | A guessed zero would attribute the event to root. Decided 16 Nov 2026. |
| E119 | Explicit replay may use the input path as a single file when the replay list is empty. Auto selection keeps separate inputs (E114). | This retains the older explicit-replay input form. |
| E137 | In proc mode, send inotify hits to the sole live enrolled root when there is one, otherwise to PID 1. Watch sensitive files and resolve them again during the run. Show container-level attribution. The demo can read a sensitive file and a canary in one plan. | Inotify gives no reader PID. This lets the demo show taint and canaries with that limit visible. Decided 17 Nov 2026. |

## Enrollment

| ID | Decision | Why |
|---|---|---|
| E33 | Hold DNS entries for 15 minutes after refresh and cap the map at 4096 entries in [netmap.py](../locard/netmap.py). Prefer to retain unexpired AI names (E37). | The limits were chosen by judgement. Unrelated lookups should not displace AI entries first (B11). Decided 15 Nov 2026. |
| E37 | Evict expired entries first, then the oldest unprotected entry. If all live entries are protected, evict the oldest protected entry and warn. | The two-table approximation keeps room for new answers even when protected entries fill the map. Decided 15 Nov 2026. |
| E39 | Enroll on an AI domain, a recognized model path or an AI config or credential-file open. The signalling process becomes the root, acquires its descendants and merges under a later-enrolled ancestor. E103 adds key names in proc mode. | Enrolling a parent directly would promote a shell when only its child contacted an AI endpoint. Decided 15 Nov 2026. |
| E51 | Keep each domain in [ai_domains.toml](../config/ai_domains.toml) with an optional fake address. Only addressed domains are faked by the recording tools. | The recorder and detector share one list. Decided 15 Nov 2026. |
| E60 | Trust the model path rule when the live magic-byte read is too short. | A model still being written can be an enrollment signal. Decided 15 Nov 2026. |
| E61 | Keep the measured shared Google domains as destinations with enrollment disabled, and enroll agy from its credentials. E89 adds per-process DNS attribution. | Five original agy recordings shared 16 Google IPs with ordinary Google services. The benign corpus lacked real network traffic to measure this error. Decided 15 Nov 2026. |
| E62 | The agy UDP connect to port 53 may count when it meets the AI-domain rule. | The same process connects to port 443 shortly after in E47. Decided 15 Nov 2026. |
| E63 | Set look-back and merge behaviour per detector. | The agent's first exec preceded its first AI signal in all seven original real-agent probes in E47 and E49. Decided 15 Nov 2026. |
| E89 | Use DNS answers attributed to the connecting process for AI domain enrollment and taint. A lookup by another process is insufficient. E108 covers sensor-seeded entries in proc mode. | This avoids attributing shared IPs across processes. The original seven Google hard negatives all enrolled before the change. Cached DNS, encrypted DNS and hard-coded IPs can leave no signal. Decided 16 Nov 2026. |
| E100 | In proc mode, use sensor-seeded AI-domain IPs (E108) and configured AI key names. | The source lacks Tracee DNS events. [EBPF-CAPABILITIES.md](EBPF-CAPABILITIES.md) records proc visibility at matching UIDs. Decided 16 Nov 2026. |
| E103 | Only the proc source emits `EnvKey` with configured names from [ai_signals.toml](../config/ai_signals.toml). Keep Tracee's environment capture off. | The event carries names only. Tracee's environment capture would retain values in recordings. Decided 16 Nov 2026. |
| E107 | Recognize Ollama blob paths with live magic checks, and enroll clients on listed loopback ports. [ai_signals.toml](../config/ai_signals.toml) lists 11434 for Ollama and 1234 for LM Studio, with the latter unverified in the original decision. | An agent using a separate local model server may never open the model. Recognizing the listening process from bind events is future work. Decided 16 Nov 2026. |
| E108 | In proc mode, seed only startup answers in private or loopback ranges, using a 2-second lookup timeout per name in [procsource.py](../locard/procsource.py). | This limits incorrect attribution through public shared IPs. Private addresses can still be shared (A4-1). Decided 16 Nov 2026. |
| E117 | Read local AI tool names from enrollment signals. Let a simulator plan use a loopback literal as its base URL. | This lets local-model plans exercise the tool attribution used by the live sensor. |
| E126 | Use live magic-byte reads of up to 8 bytes through [enroll.py](../locard/enroll.py). Fall back to the path rule on unavailable or short reads and warn once per sensor. Replay uses path rules alone. | A replay should give the same result without the original files. |
| E129 | Keep the freeze response in the hackathon scope. Put offline behavioural enrollment before policy domains and live behavioural enrollment (B23, B24, B25). | Containment was the higher priority. Later decisions E133 and E157 refined the two enrollment proposals. Decided 17 Nov 2026. |
| E139 | Superseded by E157: port the locked behavioural rule behind a default-off option. | Decided 17 Nov 2026. |
| E151 | Add `chatgpt.com` as an OpenAI domain. Keep the Codex inventory probes out of scored sets. | The Codex login probes used this domain and already enrolled through credentials. Adding it enables taint destination matching and brings a browser false-alarm risk. Decided 18 Nov 2026. |
| E157 | Port locked B25y behaviour off by default. Allow it in the demo only if vendor-or-behaviour adds zero negative runs with alarms over vendor-only and vendor-blind behaviour yields at least 24 of 30 prospective Codex detections (E163). Report Haiku and aider separately. The desktop check included two Ubuntu sessions and two hand sessions and excluded the capture in B27. | Scripted data missed desktop and IDE negatives. The held-out check added negative runs with alarms, so the option remains off. Decided 18 Nov 2026. |
| E158 | Proposed 18 Nov 2026 and deferred at the evaluation freeze (E166). Require both a vendor signal and B25y behaviour to enroll (B29). | The proposed gate could reduce alarms on fixed-command AI scripts at a cost to recall. It needs a new enrollment mode and fresh held-out data. |
| E161 | Port WorkspaceJoint from B25v with a configured 1.5-bit bonus. Allow it in the demo only if it independently passes E157's gate and B25y passes too. Exclude Copilot from this gate. | The bonus was chosen after seeing misses on Copilot. Only held-out data could validate it. Decided 18 Nov 2026. |
| E163 | Count only `agent_detected` toward the E157 and E161 vendor-blind gate of 24 out of 30 Codex runs, as implemented in [score_of_record.py](../tools/score_of_record.py). | This matches the earlier B25 gates and measures behavioural detection rather than direct canary evidence. Decided 18 Nov 2026. |

## Canaries

| ID | Decision | Why |
|---|---|---|
| E40 | Plant realistic decoys without replacing files. Allowlisted identities suppress opens only outside enrolled trees. | A lookalike process name inside an enrolled tree cannot suppress the touch. B13 tracks remaining identity limits. Decided 15 Nov 2026. |
| E56 | Convert stat device numbers to Tracee's kernel encoding in [canary.py](../locard/canary.py). Shift the major number by 20 bits and combine it with the minor. | Comparing the two encodings directly silently misses inode matches. Decided 15 Nov 2026. |
| E57 | Use a full allowlist match for an orphan's recorded name. | A prefix match would be easier to misattribute. Indexers that were already running may appear under truncated names (B4). Decided 15 Nov 2026. |
| E58 | Match home-relative rules under `/home/<user>` and `/root`. | This covered the demo VM layout. User-specific home discovery is B16. Decided 15 Nov 2026. |
| E59 | Limit canary labels to 40 characters and shorten identities as needed for the wire detail limit of 120. See [canary.py](../locard/canary.py) and [the event schema](../schema/event.schema.json). | Both fields contribute to the evidence text. Decided 15 Nov 2026. |
| E101 | Use inotify `IN_OPEN` on canaries for the unprivileged source. Attribute hits at container scope (E137). | The shared-files setup needs no extra capabilities and inotify gives no opener PID. Decided 16 Nov 2026. |
| E112 | In [canaries_admin.py](../locard/canaries_admin.py), record planted paths, labels, device, inode and SHA-256 in the manifest. In live mode watch only manifest decoys with matching device and inode. Preserve files that predate planting or have since changed. | Existing files must stay safe. Cleanup and future recording metadata need to know what was planted. Decided 16 Nov 2026. |
| E140 | Label the PID 1 fallback as container-level. Resolve literal home-relative sensitive patterns directly and bound warnings from the sensitive-file walk. | PID 1 is not necessarily an enrolled agent. Literal resolution reaches SSH and cloud-credential paths that a walk can skip. Decided 17 Nov 2026. |

## Taint

| ID | Decision | Why |
|---|---|---|
| E50 | Flag a sensitive read and an AI connection in the same enrolled tree, including a connection observed before the read and still considered live. | The real probes showed both in-process reads and child reads over connections opened at startup. Decided 15 Nov 2026. |
| E66 | Count every configured AI domain as a taint destination, including entries with enrollment disabled. | Taint requires enrollment already. Shared-IP exclusions for enrollment should not remove agy's destinations. Decided 15 Nov 2026. |
| E67 | Use a 120-second read-first and late-enrollment look-back from [sensitive.toml](../config/sensitive.toml). | Original real agents connected first. The simulator also modeled read-first behaviour. The interval was chosen by judgement. Decided 15 Nov 2026. |
| E68 | Keep taint within the process tree. Propagation through files is B18. | Tree-wide tracking covered the original child and MCP process cases. Decided 15 Nov 2026. |
| E69 | Use the configured 8-bit taint weight in [sensitive.toml](../config/sensitive.toml). | The original value was judgement. A taint event also reports directly. Decided 15 Nov 2026. |
| E70 | Use the categories in [sensitive.toml](../config/sensitive.toml) for customer exports, environment files, SSH keys, cloud credentials, kube config and private keys. Exclude agent credentials. Prefer the root's tool identity, then the destination's vendor (E145 covers policy-only domains). | Agent credential opens are ordinary for agents. The remaining categories cover user secrets without sending paths. Decided 15 Nov 2026. |
| E84 | Exclude recognized canary opens from taint, even when allowlisted or deduped. Forget absorbed roots through detector-specific merge handling. Count cumulative and live roots separately and log dropped payloads. | This avoids counting one open twice, keeps state bounded and lets the pipeline continue after a bad finding. |
| E92 | Use the configured canonical destination lookup in taint. Exclude canaries at the pipeline boundary. | The same lookup respects overlays. The sensitive rule can still match a backup name when it is a real key. Decided 16 Nov 2026. |
| E95 | Notify taint and canary handlers on prune and merge. | These handlers own per-root state that the general detector list did not clear. Decided 16 Nov 2026. |
| E96 | Retain process-level reads and connections on enrollment merge, and transfer dedupe state to the higher root. Clear state on prune. | Throwing out reads misses flows. Losing dedupe can make one read count twice. Decided 16 Nov 2026. |
| E133 | Use a compatible server's `ai_tool_domains` for taint destinations. Keep enrollment on the local domain list, which wins overlaps. | A policy can list ordinary chat sites that would enroll browsers if policy domains also enrolled. Decided 17 Nov 2026. |
| E141 | Deduplicate by root, label and destination domain. Two distinct destinations can produce two 8-bit findings and clear the 10-bit ledger threshold (E69, E93). | A second destination is a separate possible flow. The same destination stays deduplicated. Decided 17 Nov 2026. |
| E145 | For a policy-only destination use the policy tool name as `ai_tool`. If multiple tools name it, take the first in sorted order. | The domain is already in its own field and the tool name is more precise for grouping. Decided 17 Nov 2026. |
| E164 | Remember reads even when their first flow is deduped. A later connect within the E67 window can alert when the relevant destination dedupe expires (E105, E141). | This keeps the look-back rule consistent on both sides of the dedupe boundary. Decided 18 Nov 2026. |

## Agent loop and statistics

| ID | Decision | Why |
|---|---|---|
| E73 | Use agent loop as the shipped statistical detector. Configure the fusion threshold, weights and decay as judgement calls. E153 records the later lineage trial. | In the early corpus, all 99 AI-without-agent enrolled trees from 52 recordings spawned no children and all seven real agents spawned 3–68, as recorded with this decision. That corpus could not calibrate a second detector or a false-alarm-derived weight. Decided 15 Nov 2026. |
| E75 | Use enrolled-tree process spawns as the loop signal and report commands over elapsed time. Packet bursts and hybrid signals remain future work. | The recording policy captured DNS and had no other packet telemetry for the original 118 recordings. Decided 15 Nov 2026. |
| E78 | Use a robust scale floor of one event for counts. For timing features in the original realism plan, use 1.4826 times MAD, fall back to standard deviation at zero MAD, and report no spread when both are zero. | A count has a natural unit. Timing needs no arbitrary lower bound. Decided 15 Nov 2026. |
| E91 | Count commands and elapsed time over the full CUSUM excursion. Attribute a finding to the root and keep parameters with source notes in [agent_loop.toml](../config/agent_loop.toml). | The evidence text matches the score and the root outlives short-lived children. Decided 16 Nov 2026. |
| E146 | Tune only `h` over 2, 3 and 4 by maximizing Wilson weight on end-to-end `agent_detected` runs. Break ties toward higher `h`. Keep the strict `S > h` trigger, other parameters and empty-window decay. The shipped fallback uses 4 (E153, E165, E166). | A smaller threshold also lowers bits per alarm. The outcome of interest is the fused event, not the detector crossing alone. Decided 17 Nov 2026. |
| E162 | Tick replay one agent-loop window past the final event while keeping measured host-hours unchanged. | The live loop can close the final window after the last event. Decided 18 Nov 2026. |

## Lineage

| ID | Decision | Why |
|---|---|---|
| E104 | Keep separate lineage config and model objects. In [fit_lineage.py](../tools/fit_lineage.py), the fitting defaults are smoothing 5, vocabulary cap 64, at least two scenarios, and Wilson z = 1.96. Keep an implicit other bucket. For simulator burst fields, preserve older random streams when defaults are used and isolate the dedicated read turn. | This follows the other detector interfaces and keeps old scenario seeds reproducible. |
| E109 | Count distinct normalized child identities even when their modeled edges use the same other bucket. Bound state at the trigger threshold. | A small fit corpus should not turn several unusual child programs into one observed edge. Decided 16 Nov 2026. |
| E110 | Union lineage edges and carry over the alarmed flag when absorbing an enrolled root. | A merge must neither lose evidence nor repeat an alarm. Decided 16 Nov 2026. |
| E116 | Use a root lookup during lineage forget and expose tuning weights and counts through the fitter. | This matches taint's merge interface and keeps tuning directly testable. |
| E122 | Fit the model on benign data and tune its threshold and edge count with Wilson weight on the E118 tune split, using a grid of up to 12 points. Missing positives or negatives produce zero weight and a warning. E152 refines the tie rule. | The benign percentile at 6 bits caught only 2 of 37 agent trees in the original comparison. Decided 16 Nov 2026. |
| E148 | Superseded by E153: evaluate an explicit lineage-on primary against a lineage-off fallback. | Decided 17 Nov 2026. |
| E152 | With fit-split AI-without-agent negatives in the grid, prefer the smallest feasible tau on ties. Without them prefer the higher tau. Preserve the full split table and use live detector wiring in replay. | The false-positive constraint already excludes loose points. Decided 18 Nov 2026. |
| E160 | For the freeze lineage grid, tune on 5 agy and 10 Haiku positives. The decision records 223 benign and 136 fixed-script fit runs from 28 families as the E152 fitting inputs. Report simulator results separately. | Tuning on scripted spawns would fit the simulator. Decided 18 Nov 2026. |

## Fusion

| ID | Decision | Why |
|---|---|---|
| E93 | Use a per-root ledger with a 10-bit threshold, a 10-minute exponential half-life and a cutoff after four half-lives, as in [fusion.toml](../config/fusion.toml). Emit `agent_detected` once per root. Count agent loop, taint and canaries in the shipped config (E105). | A loop alarm or combined independent evidence can cross the threshold. Decay limits how long findings contribute. Decided 16 Nov 2026. |
| E94 | Keep a configured 10-bit local-model inventory score, outside the shipped counts. Drop ledger evidence strictly after four half-lives, as in [fusion.toml](../config/fusion.toml) and [fusion.py](../locard/fusion.py). | The inventory score was chosen by judgement. At four half-lives only 1/16 of the original weight remains. Decided 16 Nov 2026. |
| E105 | A canary emits its own 20-bit event and contributes 4 bits to fusion. With 8-bit taint the total is 12. Deduplicate taint for 2400 seconds, four half-lives. See [fusion.toml](../config/fusion.toml) and [sensitive.toml](../config/sensitive.toml). E141 refines the dedupe key. | The original 256 recordings had no canary opens, so one touch lacked a measured false-positive rate in an enrolled tree (B20). Decided 16 Nov 2026. |

## Response and freeze

| ID | Decision | Why |
|---|---|---|
| E10 | Superseded by E106: keep log-only as the default and allow opt-in containment. |  |
| E106 | On canary or taint triggers, freeze only when configured and a compatible server returns block. Stop the subtree at the nearest independently enrolled ancestor, parent first, with bounded rescans and protection for PID 1, the sensor, its ancestors and listed services. Persist stoppages for thaw. Report a successful stop as blocked. Resume on leaving block, clean exit or local thaw (E131, E169). | Tracee reports after the fact. Stopping contains later activity and is reversible. Freezing a shared session group or killing a process would broaden the effect. Decided 16 Nov 2026. |
| E113 | Compare process start times on a shared clock with a configured 1000 ms tolerance in [response.toml](../config/response.toml). Save PID and start time in the local ledger. | Boot time from proc has whole-second resolution, while Tracee timestamps use nanoseconds. The tolerance was chosen by judgement and still needs VM measurement (A8-4). |
| E131 | Inject the responder into the pipeline and keep signal and policy I/O in the runner and CLI. Use the responder result to choose blocked or logged. Check policy before input, thaw on leaving block and on clean exit, and expose local thaw. | The same gate serves the runner and the pipeline without putting I/O in detectors. Decided 17 Nov 2026. |
| E134 | The initial design kept monitor mode after a failed first policy read and waited for the next version. The B26 fix now retries on heartbeats until a read succeeds. | A failed policy read leaves the sensor in log-only mode until it learns otherwise. Decided 17 Nov 2026. |
| E168 | In proc mode require `IN_ACCESS` for sensitive files and keep `IN_OPEN` for canaries. Keep container-level attribution. E171 changed the demo overlay default. | A write-only open is insufficient for taint. Inotify provides no opener PID. Decided 19 Nov 2026. |
| E169 | Exclude s40601 from round two and T72. It starts about 7 seconds late and misses setup and the root exec. Thaw before the end-of-input drain. See the [reported results](../README.md). | The incomplete trace cannot be attributed. A process stopped by the sensor should already be thawed if shutdown stalls in the drain. Decided 19 Nov 2026. |

## Wire and client

| ID | Decision | Why |
|---|---|---|
| E8 | Keep the sensor package standard-library only. Test and evaluation dependencies are optional extras in [pyproject.toml](../pyproject.toml). | This limits the runtime dependency footprint. |
| E34 | Allow slashes in evidence detail and cap it at 120 characters, as in [the event schema](../schema/event.schema.json). Detectors supply labels in place of sensitive paths. | A slash filter would reject ordinary text and still allow bare filenames. Decided 15 Nov 2026. |
| E38 | Validate finite evidence bits, chain entries of 1–128 characters, and required taint tool and domain fields in [report.py](../locard/report.py). Keep detector and event-type names aligned with the sensor's wire schema. | Producer errors should surface locally before sending a batch. Decided 15 Nov 2026. |
| E41 | Use configured `os_user` or `LOCARD_OS_USER` when registering. Otherwise choose the lowest UID at or above 1000 in passwd, as in [client.py](../locard/client.py). Registration carries `LOCARD_ENROLL_CODE` when set (P6). | A single registration fits a personal laptop. B14 covers shared hosts. Decided 15 Nov 2026. |
| E53 | Use synchronous sends with bounded timeouts. End a flush at the first failure, keep its batch queued and back off from 1 to 60 seconds. Remove batches after a recognized result including HTTP 400, retain malformed success replies and retry registration once on HTTP 401. Count oldest-first queue drops (B33 covers catch-up). | The single-threaded runner can resume collection after a failed attempt. See [client.py](../locard/client.py) for the batch, retry and backoff rules. Decided 15 Nov 2026. |
| E76 | The owner decides semantics, scope, privacy, the wire schema and reported numbers. The advisor handles reversible implementation details and approves glue and tooling test lists. | The owner retains control of core interfaces, test lists and merges. Reversible details need less review. Decided 15 Nov 2026. |
| E85 | Match TOML keys to settings fields, with environment and CLI overrides. Stamp the current policy version on payloads, and handle client and OS failures around periodic I/O. | The same settings work across launch paths and transient failures can leave the collection loop running. |
| E98 | Use PyYAML for Compose checks in the test extra in [pyproject.toml](../pyproject.toml). | The sensor remains standard-library only (E8). Decided 16 Nov 2026. |

## Evaluation

| ID | Decision | Why |
|---|---|---|
| E24 | Automate recordings from scenario headers. Save seeds and put a run ID in the scenario's command line for evaluation. Drive VM runs in batches. | Manual labels were easy to get wrong and VM time was limited. |
| E25 | Split scripted data by scenario family and report real and hand-recorded sessions separately. E42 and E135 refine the grouping and E46 and E132 specify real-agent splits. | Otherwise the evaluation can measure recognition of scripts written for the project. |
| E26 | Record with the fake AI endpoint over HTTPS on loopback and real DNS through dnsmasq and systemd-resolved. Get fake domains from [ai_domains.toml](../config/ai_domains.toml). | Enrollment needs DNS answers in the trace. Hosts-file entries produce no DNS packet. |
| E28 | Use no paid API calls for the hackathon recordings. Subscription-based real-agent runs were approved separately in E45. | The project had no API budget. Decided 15 Nov 2026. |
| E30 | Keep scenario assets and settings in the copied scenario and config trees. Derive labels from script headers, trust the fake endpoint's certificate in the VM and cover the runner with a hello scenario. Streaming was a separate tooling change. | This kept recording inputs reproducible and TLS clients realistic. Decided 15 Nov 2026. |
| E31 | The original Sun 15 fake-DNS probe saw the client receive an answer for `api.openai.com` and connect to `127.10.0.1:443`. The two resolver processes had their own events. | This showed that the trace could support per-process DNS attribution (E89). |
| E42 | Group scripted splits by class and family. Reuse family names across classes. | Existing scenario metadata stays valid. Decided 15 Nov 2026. |
| E44 | Superseded by E45: use a subscription-backed real agent as the main study route. | Decided 15 Nov 2026. |
| E45 | Use headless agy on a subscription in an isolated VM with real networking and fake endpoints disabled. Add Claude Code through its subscription when quota allows. The original cap was about 20 runs per night, subject to quota. E46 and E132 revise how the data is split. | A fast model gives more realistic command timing than a small model on the VM's CPU. Decided 15 Nov 2026. |
| E46 | Use agy as calibration data. Exclude early Claude probes from numerical reports and use them for qualitative design only. Keep hand sessions for test. E132 revises the Claude batch split. | Splitting by agent tests generalization to a different harness. Decided 15 Nov 2026. |
| E47 | In five original agy probes, connections opened in about 1.4 seconds and were reused. agy spawned shell tools, read sensitive files itself and opened its own credentials. Its API hosts differed from the generic Gemini API. Its port-53 UDP connects were unexplained. | These observations motivated domain inventory, spawn-based loop evidence and order-free taint. |
| E48 | Make simulator connection reuse, in-process versus child file reads and shell invocation plan options. Use the measured agy behaviour for the original defaults. | A plan can model different agents without changing the simulator. Decided 15 Nov 2026. |
| E49 | In two original Claude Code probes, connections opened in about 3.5 seconds and were reused. Child tools read the export. The native versioned executable also ran ripgrep under a different argv name, and Claude opened its credentials. | These observations informed taint, the simulator and versioned and multi-call identity. |
| E54 | Find the first exec by the run UID with an argument equal to the run ID or ending in it as a named assignment in [scenarios.py](../tools/scenarios.py). | Substring matching picked wrapper processes in manual agy recordings. Decided 15 Nov 2026. |
| E55 | In the original realism plan, use robust scaling for numeric features, with a count floor of 1 (E78). Count only runs with intervals for per-turn summaries. Flag insufficient data and key features by run ID. | A made-up zero interval or confidence interval would imply precision the data lacks. Decided 15 Nov 2026. |
| E64 | Impute missing timings from the training-fold median. Leave count zeros in place. | Zero seconds would be an extreme timing value. A pooled median would leak the held-out run. Decided 15 Nov 2026. |
| E65 | Report Jensen–Shannon divergence for transitions in bits but keep it out of the realism ranking. | It has a different unit and would need a permutation null to rank it. Decided 15 Nov 2026. |
| E72 | Check one real agy run's stream fields and turns file before a batch. | One rehearsal is cheaper than an incorrectly labelled batch. Decided 15 Nov 2026. |
| E77 | Add 3–5-minute agy runs with about 10 tasks, five seeds per hard-negative scenario, real-network benign sessions and a 6–8-hour benign soak to the recording plan. | The five initial agy runs were 8–40 seconds. The original benign corpus had 1.8 hours and no real network traffic. Decided 15 Nov 2026. |
| E81 | Cover one deliberate AI DNS lookup in the benign network scenarios. Keep offline checks scoped to offline scenarios, check ordering after batch grouping and represent soak gaps as an idle scenario. | The lookup exercises a realistic negative and the offline runner needs no internet. |
| E86 | Fetch completed recordings even when a batch stops after repeated failures, then report failure. Extract agy turns after a successful recording start even on run failure or timeout. | Partial recordings and turns can still be useful. |
| E90 | Split simulator plans into separate families. Report by agent with family fallback, keep fit and tune rates separate from the headline and attribute events through the shared pipeline. | The evaluation should measure the detector wiring used live and preserve held-out results. Decided 16 Nov 2026. |
| E118 | Keep all agent runs out of fit. Split scripted agent families between tune and report and put the five original agy calibration runs in tune. The initial four simulator families split two and two. Benign and fixed-script negatives keep 60/20/20 (E135). | Calibration needs positive runs in tune, but the model fit does not. Decided 16 Nov 2026. |
| E120 | Use only the report split for the family-split false-alarm headline. Give hand recordings a separate line. | Hand sessions were never tuned on and have a different provenance. Decided 16 Nov 2026. |
| E121 | On a negative run count `agent_detected`, `taint_flow` or `canary_touch` as a false alarm. Report `local_model` as inventory. | Loading a model can be completely legitimate. Decided 16 Nov 2026. |
| E128 | Keep Copilot CLI out of fit and tune and report it separately as an unseen agent harness. Permit only qualitative inventory work on its three probes. | The harness chooses its own model. Avoid adapting parameters to its test runs. Decided 17 Nov 2026. |
| E132 | Split 20 Claude Haiku sessions by seed, odd for tune and even for report, 10 each. Keep four Sonnet runs report-only, exclude probes and leave hand sessions in test. | Both Haiku splits keep the same task mix. Sonnet provides a report-only model. Decided 17 Nov 2026. |
| E135 | Assign benign and AI-without-agent families within each class to approximately 60/20/20 fit, tune and report, with the explicit agent and probe rules taking precedence. | The earlier hash left scripted benign activity out of report. Decided 17 Nov 2026. |
| E136 | Report Claude Haiku and Sonnet separately and provide a combined Claude line. | A combined number can hide the report-only Sonnet result. Decided 17 Nov 2026. |
| E138 | Use a positive policy-version value, remove all vendor signals in the blind pass and compute host-hours from metadata in the B23 replay. | These checks make blind and vendor-aware runs comparable and avoid counting replay wall time. Decided 17 Nov 2026. |
| E142 | Record a benign and an agent desktop session separately. Count inline completion and passive chat as benign. An agent session requires active command execution or autonomous editing. | Whole-session labels cannot score a mixture reliably. Normal development includes completion and chat. Decided 17 Nov 2026. |
| E143 | For B23 Rule 1, tune a grid of 1, 2 or 3 minimum gaps crossed with 0.5, 1 or 2 seconds in [behav_enroll.py](../tools/behav_enroll.py). Report on the report split once. Merge host sets and consider descendant gaps. | The first values were unfitted and 21 of 90 Copilot runs were at the threshold in the original diagnosis. Decided 17 Nov 2026. |
| E144 | Keep split assignments append-only. Assign new families on arrival under E135, and disclose retuning after seeing report scores or report on new families. | Moving already fitted families into report would leak data into the headline. Decided 17 Nov 2026. |
| E147 | Use only real-agent tune positives for the B23 grid and agent-loop threshold. Report the simulator separately. | Tuning on scripted rhythms would fit the simulator. The original Rule 1 also ignored its private endpoint. Decided 17 Nov 2026. |
| E149 | Freeze existing splits on 17 Nov at 23:10, before lineage fit. The original fitting snapshot held 14 families. Add new families under E144. | Late families must not move any family that the model already used. Decided 17 Nov 2026. |
| E150 | Hold out prospective seeds 30001–39999. Set lineage tau or its selection rule before looking at scores, then score once without using these runs to fit or tune. | Both the owner and advisor had already seen earlier report-split numbers. Decided 18 Nov 2026. |
| E153 | Score both frozen configs once. Primary uses `h = 2` and lineage with the E152 constraint. Fallback uses `h = 4` and lineage off. Both use E151 domains. Ship the fallback after any strict prospective negative alarm (E121, E165). The fallback shipped. | The loop threshold changes bits per alarm, so lineage and threshold need joint evaluation. A ship rule set after scoring would tune on the held-out data. Decided 18 Nov 2026. |
| E154 | Keep the new private Ubuntu browsing sessions held out for B25x and E153 and score them once after freezing the rules. Check exclusion of prospective data in the threshold tuner's tests. | The mainly browsing sessions cover a confound missing from scripted VM negatives. Decided 18 Nov 2026. |
| E155 | Score T60 scripted desktop negatives (33xxx), T61 local-model agents (34xxx) and the E154 Ubuntu sessions with both E153 configs. Count desktop false alarms in the ship rule. | Additional held-out negatives make the ship criterion harder to meet. Decided 18 Nov 2026. |
| E156 | Report both labels. The strict label treats fixed-command AI scripts as negatives and governs the headline and ship rule. The broad label accepts two or more AI round-trips with actions in between, as defined in [eval/edr/LABELS.md](../../eval/edr/LABELS.md). The broad label was adopted after T58 smoke alarms, before prospective scoring. Keep the existing event schema and describe observed agent-like behaviour without claiming who chose commands. | Fixed-command loops can matter to an operator. The strict result records the distinction the telemetry cannot make. Decided 18 Nov 2026. |
| E159 | Keep the 64 prospective T58, T60 and T61 recordings out of the test suite's recording directory and skip prospective runs in replay tests. Routine tests briefly replayed them before formal scoring on 18 Nov and exposed some T58 findings. | The ship rule and lineage fitting inputs were fixed for the scoring run. The separate directory and exclusion guard prevent repeat exposure. Decided 18 Nov 2026. |
| E165 | Approve [eval/edr/LABELS.md](../../eval/edr/LABELS.md). Confirm that any primary alarm on a strict negative selects the fallback even if the fallback also alarms. Include T65 real VS Code runs (35001–35050). | These choices preceded the freeze and prospective scoring. Decided 18 Nov 2026. |
| E166 | Freeze primary and fallback configs with vendor-only, B25y and WorkspaceJoint variants under [the evaluation freeze](../../eval/edr/freeze-wed18). Primary uses lineage tau 5, at least three edges and 0.29 fusion bits. Round 1 compares E153 configs. Round 2 scores the winner's variants using its manifest. Defer E158. | The timestamped configs and SHA-256 manifests let reviewers check what preceded scoring. Decided 18 Nov 2026. |
| E167 | Treat the original 174 public held-out runs as research development data after scoring. Keep shipped numbers from runs 1, 2 and 2b. Lock B31 before opening round-two seeds 40001–49999, label them `prospective2` and score once. Exclude private desktops from the research inputs. | The first split was spent. Fresh held-out data supports a separate exploratory result. Decided 19 Nov 2026. |
| E175 | Document B31 and the revised candidate as unshipped research. Give the locked round-two results, limits and aider prompt exposure in the [sensor README](../README.md). | Readers can distinguish exploratory evidence from the shipped evaluation. Decided 19 Nov 2026. |

## Demo and Compose

| ID | Decision | Why |
|---|---|---|
| E29 | Move simulator work ahead of the evaluation batch so the same simulator can support recordings and the demo. | Both depended on the simulator. |
| E43 | Keep the recording agent simulator under [eval/edr/scenarios/agent/agent-sim](../../eval/edr/scenarios/agent/agent-sim). Compose has its own demo packaging. | The recording runner already copies the scenario directory. Decided 15 Nov 2026. |
| E74 | Put fictional mock AI domains in demo overlays. Keep the base inventory for real endpoints. | Keeping overrides local avoids changing name resolution for other services. Decided 15 Nov 2026. |
| E88 | The default in [edr/compose.yaml](../compose.yaml) shares agent-sim's PID namespace and UID with the sensor. Use no extra capabilities or host PID namespace by default. Keep the one-shot bundled replay and use the opt-in eBPF profile with the capability set from [EBPF-CAPABILITIES.md](EBPF-CAPABILITIES.md). | The demo had to work without guaranteed privileged containers, host PID or a known kernel. Decided 16 Nov 2026. |
| E97 | During the hackathon, keep sensor services in their own Compose file for inclusion by the team stack. The current [edr/compose.yaml](../compose.yaml) runs directly. | The file remains self-contained for standalone use. Decided 16 Nov 2026. |
| E99 | The demo mock listens on port 443 using plain HTTP in [edr/compose.yaml](../compose.yaml). | Connection telemetry sees the endpoint and port either way. The standalone mock needs no certificates. Decided 16 Nov 2026. |
| E123 | Keep the `edr-mock-ai` service name. The old network and include setup belonged to the team stack. | The distinct name originally avoided a service-name collision. Decided 17 Nov 2026. |
| E124 | Plant decoys when agent-sim starts. Share its home and canary manifest via read-only mounts in the sensor and wait for the planter healthcheck. Start the live sensor with auto source selection. Recording manifest metadata remains B22. | Copying planted files into a volume can change their inodes. The sensor needs to see the finished decoys. |
| E125 | Give the canary manifest its own setting and keep the default under the state directory. In Compose, mount it read-only from canary-state and keep registration state on a separate writable volume. | The sensor can read the planted decoys without sharing its credentials or needing write access to the manifest. |
| E127 | Use a private writable `edr-state` volume in [edr/compose.yaml](../compose.yaml). Mount canary-state separately at the read-only manifest location. | A read-only state directory originally prevented registration state from being saved. Decided 17 Nov 2026. |
| E170 | Superseded by E171: give the live demo a synthetic identity and log-only default. | Decided 19 Nov 2026. |
| E171 | Give the live demo and replay the synthetic OS user `demo`. Keep the main demo overlay log-only and keep a separate freeze-enabled overlay. Both current Compose sensors run dry-run. | Scripted data should look synthetic. Dry-run keeps policy at monitor, so even the freeze overlay needs a live run with a compatible server returning block. Decided 19 Nov 2026. |
| E172 | Use Demo LLM API as the first fictional endpoint's vendor label. | The name distinguishes that endpoint from the hackathon stack's other mock service. Decided 19 Nov 2026. |
| E173 | Rotate simulator runs among Demo LLM API, Demo Code Assistant and Demo Chat Assistant on separate mock services in [edr/compose.yaml](../compose.yaml). | Proc mode maps startup AI domains by IP. Separate services let it distinguish vendors. Fictional names clearly identify simulated traffic. Decided 19 Nov 2026. |
| E174 | The hackathon team's other demo rotated three fictional tools using aliases and a shared mock. This was a team-stack detail. | That component classified by host name, so it could share one endpoint. Rotating names made the sample traffic readable. Decided 19 Nov 2026. |
| E176 | The hackathon team marked its demo as sample data and added about 60 days for the same 50 synthetic employee profiles. This was a team-stack detail. | More history filled out sample charts and a separate seed preserved the tested base data. Decided 19 Nov 2026. |
