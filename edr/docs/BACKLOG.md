# Known limits and future work

## Detection gaps

| ID | Limit or work |
|---|---|
| B2 | Review the 60-second prune grace and live-descendant rule on recordings (E16). |
| B3 | Compare Tracee's `entity_id` with the PID map on recordings. Check attribution when an event arrives late across PID reuse (E15). |
| B4 | Seed the live tree with ancestry for processes already running. Unknown ancestry currently leaves orphans (E14) and can make indexer names too short for the canary allowlist (E57). |
| B6 | Extend interpreter or flag rules in [identity.toml](../config/identity.toml) when a recording shows a miss (E18). |
| B8 | Improve interpreter identity when an option takes a separate path value before an inline-code flag. Keep the rules maintainable (E23, A3-1). |
| B11 | Measure how often connects miss the DNS map at the 15-minute hold and 4096-entry cap in [netmap.py](../locard/netmap.py). Consider quotas by tree and measure the remaining shared-IP effects. E37 settled eviction when protected entries fill the table. |
| B13 | Improve canary allowlist identity beyond a binary name, for example by checking executable path or parent. A process with a name matching an allowed program can be missed before enrollment (E40, A6-1). |
| B17 | Done: attribute Tracee DNS answers to the process that received them, see E89. |
| B18 | Explore taint through a written file when a different enrolled tree later reads it (E68). |
| B19 | Refresh a child's spawn-time parent identity when the parent first appeared as an orphan and an older fork supplies its ancestry (E12, E35). |
| B20 | Measure benign canary touches in enrolled trees on real desktops before revisiting the canary fusion weight or allowing one touch to trigger `agent_detected` (E105). |
| B21 | Check the fusion threshold when sibling ledgers merge. The merged ledger can already be over the threshold and wait for another counted finding. See [fusion.py](../locard/fusion.py). |
| B23 | Done: add an offline behaviour-only enrollment experiment and compare vendor-aware, vendor-blind and behaviour-assisted replay, see E138 and [behav_enroll.py](../tools/behav_enroll.py). |
| B24 | Done: use policy AI domains as taint destinations, see E133. |
| B25 | Done: port optional behaviour-based enrollment with a default-off gate, see E157. |
| B25v | WorkspaceJoint adds 1.5 configured bits to one eligible loop finding per process image after workspace corroboration in [loop_context.py](../locard/loop_context.py). The E161 gate leaves it off. |
| B25x | Bounded prefix replay restores recent fork and exec history at late enrollment without retaining raw exec fields. [behaviour.py](../locard/behaviour.py) carries the buffer into B25y. E154 reserved private Ubuntu browsing as held-out negatives. |
| B25y | Workspace behaviour observes source reads and child branches in [behaviour.py](../locard/behaviour.py). The frozen evaluation compared vendor-blind behaviour and vendor-or-behaviour with vendor-only. Vendor-or-behaviour added alarms on 33 negative runs, as reported in the [sensor README](../README.md), so the option remains off (E157). |
| B25z | Follow-up workspace replay checked whether AI-assisted fixed-command runs qualified under B25y. The original B29 proposal recorded no enrollments on the fit and tune loop runs. This motivated the proposed gate in E158. |
| B29 | Evaluate vendor signal AND B25y behaviour on fresh held-out data (E158). It may remove alarms on fixed-command AI scripts at a recall cost. [score_of_record.py](../tools/score_of_record.py) reserves `e158`. The current sensor has no AND mode. |
| B32 | Taint can miss a read when the reader is pruned before the AI connection. Keep enough ancestry for the whole read look-back (E16, E67). |
| B35 | The sensor's own model-file header reads could escape self-exclusion when Tracee reports host PIDs and the sensor uses a container PID namespace. This remains unconfirmed. The acceptance run mentioned in the [sensor README](../README.md) may not have opened a model file. |

## Evaluation

| ID | Limit or work |
|---|---|
| B22 | Record planted canary labels in recording metadata from the manifest. Evaluation currently labels these runs by scenario (E112, E124). |
| B27 | Mark missing event types in recording metadata, so file-based rates can exclude captures without file events. A desktop capture lacked `security_file_open` even though the policy requested it. The cause was unverified, and E157 excluded it from the desktop check. |
| B30 | Compare future simulators against real agents using per-run features, distribution distances, whole-run resampling and a classifier two-sample test. Keep tuning positives real (E147). |
| B31 | Research only. The vendor-blind study combines source reads, short child branches and a connection with the shipped CUSUM. The locked B31 and revised candidates were each scored once on the fresh second round (E167, E169). The [sensor README](../README.md) gives the results, small-cohort limits and aider prompt exposure. These candidates are outside the shipped config. |

Collect more real desktop host-hours, including benign IDE use and previously unseen agents. Scripted runs cannot establish a desktop false-alarm rate.

## Sensor and sources

| ID | Limit or work |
|---|---|
| B16 | Resolve home-relative rules for homes listed in passwd outside the usual layouts (E58). |
| B26 | Done: retry policy reads on heartbeats until one succeeds, see E134. |
| B28 | Report degraded collection, missing event streams, lost events and sensor tampering through sensor health. |
| B33 | A synchronous flush can drain many batches and delay collection and policy checks after a network outage. Consider sending at most one batch per tick (E53). |
| B34 | Reconcile saved freeze entries on the first successful policy read after restart. Automatic thaw currently needs an in-memory transition out of block (E131). |
| B36 | Report current policy version earlier, expose proc permission errors and degraded coverage, and reject a malformed canary manifest without a canary list. |
| B37 | Check the rescan's protected-process lookup when its proc start time differs from the Tracee key. Use the same PID and start-time comparison as the stop check (E113). |
| B38 | The freezer skips a protected descendant and can still traverse its children. The protection scope is an open question below. |
| B39 | Inotify drains until the descriptor would block and does not report queue overflow. Bound work per poll and surface loss. |
| B43 | Kubernetes. Ship a DaemonSet (host PID namespace, Tracee or /proc), and map each process's cgroup to its container and pod so findings name the workload, not only the process tree. Start with container attribution from `cgroupId` (always filled in Tracee recordings), then pod metadata from the node, then the manifests and a local test cluster. Decide what workload metadata may leave the node (E34) and how the freeze treats containers (E106, E137). |
| B40 | A replaced file can stay unwatched until the next inotify rescan. Canary and sensitive paths that share an inode can also replace each other's watch mask. |
| B41 | The EOF drain can miss a late retry and does not check the stop signal. Thaw already happens before the drain (E169). Expose the drain limit in the CLI if needed. |

- Profile a lower-overhead collector against Tracee, starting with Tetragon or a small dedicated collector. Keep the normalized [events.py](../locard/events.py) interface and compare emitted events on the same workloads.
- Keep detection in Python for now. Revisit a compiled implementation for packaging or measured bottlenecks.
- Evaluate send and receive timing and byte counts on existing connections. This could expose AI activity hidden by connection reuse (E47, E49).
- Evaluate file writes, renames and deletes for agents that act without spawning tools. Consider TLS server names when DNS is unavailable, GPU device opens, Unix socket connects, local model listeners, namespace and cgroup changes, and cross-process memory access.

## Privacy

| ID | Limit or work |
|---|---|
| B1 | Consider a wire marker for process chains truncated to the 16-entry limit in [the event schema](../schema/event.schema.json) (E19). |
| B12 | Explore encrypted details for authorized review or keyed identifiers for correlation, with a wire schema and key-handling decision. Sensitive file evidence currently uses labels (E34). |
| B14 | Define per-user attribution on shared hosts. Options are one registration per user or an optional event user field in the sensor's wire schema. Set rules for privilege changes and service users (E41). |
| B42 | Consider configurable host attribution in the eBPF demo and a demo-data flag for a compatible server. The default stack monitors scripted workloads and uses synthetic attribution (E171). |

## Tooling

| ID | Limit or work |
|---|---|
| B7 | Add defensive checks for recording-tool argument handling and malformed requests to the fake endpoint. |
| B9 | Add Gemini streaming replies to the fake endpoint if a scenario needs them. |
| B10 | Let the event factories accept thread and parent fields directly where tests currently replace them. |
| B15 | Review empty config paths and decide which path restrictions make sense for deployment overlays. Review the identity defaults cache when switching configurations in one process. |
| B-T14r3 | Review timeout cleanup, partial turns files and tool-name attribution in the agy recording tools. |
| B-T14flaky | Stabilize the intermittent timeout and partial-output checks in the agy recording tooling. |
| B-T32 | An empty `FORWARDS` selects the default ports in [vm.sh](../../dev/vm/vm.sh). A single space keeps only SSH forwarding. Guard rebase of the clone base while disks still depend on it. |

Check interrupted desktop recording starts for cleanup and confirm the dry-run guarantee across the recording wrapper. Avoid using the host's real home directories in sensitive-watch tests.

## Open questions

- B38. Should a protected process also protect its descendants from a freeze?
- B27. How should recording metadata represent missing event types?

## Audit, December 2026 (fixes in progress)

The statuses reflect the merged audit.

| ID | Finding | Status |
|---|---|---|
| A8-1 | The freezer stops processes before writing its ledger. A failed write or a crash can leave stopped processes missing from thaw state and the event marked logged. | decision pending |
| A3-1 | Identity can mistake the separate value of a long option for a script. | open |
| A13-1 | The README Compose commands assumed a root Compose file. | fixed (docs pass, Dec 2026) |
| A13-2 | The README described server reporting for the dry-run Compose demo. | fixed (docs pass, Dec 2026) |
| A13-13 | The rationale described an evaluation final gate that was absent. | fixed (docs pass, Dec 2026) |
| A4-1 | An AI domain seeded to a private or loopback IP can enroll any process that connects to that IP, regardless of port. | fixed (P14, Dec 2026) |
| A4-2 | Any client connecting to the configured LM Studio loopback port can enroll. Port 1234 was unverified in [ai_signals.toml](../config/ai_signals.toml). | fixed (P13, Dec 2026) |
| A6-2 | The export-name CSV glob in [sensitive.toml](../config/sensitive.toml) can produce false taint flows and can trigger an opt-in freeze. | decision pending |
| A6-1 | The canary allowlist uses binary names and can suppress a touch before enrollment (B13). | decision pending |
| A6-3 | Canary planting and permission changes can follow symlinks in path components. | open |
| A3-2 | Orphans use raw process names under E35, so an orphaned agent can appear as bare Node. | decision pending |
| A1-1 | An unreadable executable can make the full argv path the identity input (E20). | open |
| A1-2 | A deleted executable can yield an unknown identity, including after replacement while it is running. | open |
| A1-4 | A failed inotify watch logs at debug level, leaving a canary unwatched. | open |
| A3-3 | Non-UTF-8 input can crash the reader and replay. | open |
| A2-3 | One large timestamp gap can stall replay because it steps through the gap a second at a time. | open |
| A7-2 | Loop timers and send backoff use the wall clock. | open |
| A7-4 | A NaN HTTP timeout crashes the first request. An infinite tick interval is accepted. | open |
| A7-5 | Missing human-user information can crash startup before the registration retry loop. | open |
| A7-8 | A wrong configuration directory can silently fall back to defaults. | fixed (E179, Dec 2026) |
| A8-3 | An unreadable or corrupt freeze ledger can be treated as empty and overwritten. The audit pairs this with A8-1. | decision pending |
| A8-7 | Failed thaw on leaving block is not retried. | open |
| A8-4 | The configured 1000 ms start-time tolerance in [response.toml](../config/response.toml) needs comparison with boot-time error in a VM. | open |
| A12-1 | Run names omit network mode, so open-network runs can be skipped as duplicates. | open |
| A10-1 | The offline B23 grid report includes tune runs. | open |
| A11-2 | Clone ignores an explicit snapshot when a base already exists. | open |
| A9-1 | Agent-loop threshold tuning maximized Wilson weight on about 15 positives (E146, E147) without a benign false-alarm target. | decision pending |
| A9-4 | Haiku sibling seeds went to tune and report (E132). | decision pending |
| A9-2 | Fit tools trust caller-supplied splits. The split directory builder is absent from a clone. | decision pending |
