# `locard-sensor` — Observe-Only CO-RE eBPF Collector

`sensor/` contains Locard's native Linux eBPF collector, written in CO-RE C (`sensor/bpf/`) and compiled into a static Go binary (`CGO_ENABLED=0`, `cilium/ebpf`). It emits local NDJSON records matching [`schema/sensor-record.schema.json`](../schema/sensor-record.schema.json) on stdout and optionally over a same-UID Unix socket. [`locard/sensor_reader.py`](../locard/sensor_reader.py) maps these records onto the pipeline's event types, but it is not yet wired into `locard run`: today the pipeline takes input from Tracee, `/proc`, or recordings.

> **Status:** The scaffold, record/output plumbing, ELF64 observe-only gate, and `noop` CO-RE program are landed and tested in CI. Live process, file, and socket hooks are the next milestone.

## Layout

```text
sensor/
├── bpf/                 CO-RE C programs and bpf2go generated bindings
├── cmd/locard-sensor/   Static Go CLI entrypoint
├── internal/
│   ├── record/          Typed NDJSON record definitions and schema-checked serialization
│   └── output/          Stdout and non-blocking Unix-socket fanout
├── scripts/
│   └── check_bpf_helpers.py  ELF64 bytecode verifier banning enforcement helpers and LSM hooks
├── Makefile             generate, check-helpers, lint, test, build
└── REVIEW_TEMPLATE.md   Required review checklist for every BPF hook PR
```

## Building and Testing

Requires `clang`, `go` (1.22+), `libbpf-dev` / `libbpf-devel`, and `python3`:

```bash
make -C sensor check-helpers lint test build
./sensor/bin/locard-sensor --dry-run
```

## Observe-Only Guarantee

Every compiled BPF object under `sensor/bpf/` is checked by [`scripts/check_bpf_helpers.py`](scripts/check_bpf_helpers.py) in CI:

- **Allowed:** read-only inspection helpers, ring buffer / map operations, and `bpf_ktime_get_boot_ns` for monotonic timestamps.
- **Banned:** enforcement helpers (`bpf_send_signal`, `bpf_override_return`, `bpf_probe_write_user`, etc.) and all `SEC("lsm/...")` hooks.

Every PR that adds or modifies a BPF program must be **one hook per PR** and include a completed [`REVIEW_TEMPLATE.md`](REVIEW_TEMPLATE.md) in the PR description.
