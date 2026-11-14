# EDR backlog: improvements for later

Things we chose **not** to do now, with why and when to look again. Not work for agents: nothing here starts without a card in `TASKS.md`.
Add an entry whenever a decision leaves a known gap or a "maybe later". Remove it when it becomes a task or is dropped (say which).

| # | Idea | Why not now | Revisit | Source |
|---|---|---|---|---|
| B1 | Contract flag for a truncated `process_chain` (e.g. `process_chain_truncated: true`), or keep both ends with a marker | Needs a contract change (Marios + team); chains over 16 are rare | After the eval run (Wed 18), if real chains hit 16 | E19 |
| B2 | Review the prune rule: the 60 s grace period and "no live descendants" | Marios accepted E16 as a rough draft | **Before Wed 18**, with real recordings | E16 |
| B3 | Check `entity_id` against our `pid → ProcKey` lookup on recordings, and close the PID-reuse gap inside the ~4 ms reorder window | Very rare; sorting covers most of it | When T6 (replay CLI) exists | E15 |
| B4 | Seed the tree from `/proc` at live-sensor startup (parents of pre-existing processes) | Replay works without it | Before the live sensor (Sun/Mon) | E14 |
| ~~B5~~ | **Became T11a–c (Sun 15).** Automated recordings (scenario runner, fact-based session labels, split by scenario family) | Touches `dev/vm/tracee.sh`; only Marios can test it | Tue 17 at the earliest | HANDOFF §3 (proposed T11) |
| B6 | Extend the interpreter list (E18) or the flags-that-take-an-argument list (T1) | Current list covers the agents we expect | When a recording shows a miss | E18, T1 |
