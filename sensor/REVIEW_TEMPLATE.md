# BPF Hook Review Sheet Template

Every PR that adds or modifies a BPF program under `sensor/bpf/` **must** include a completed copy of this sheet in the PR description (or `planning/reviews/<stage>-review-sheet.md`). All BPF programs and loader changes are **core** and require maintainer approval.

## 1. Hook & Kernel Compatibility
- **Program file & section:** `sensor/bpf/<name>.bpf.c` (`SEC("...")`)
- **Hook type:** `tracepoint` / `tp_btf` / `fentry` / `fexit` / `kprobe` *(LSM BPF is banned)*
- **Kernel source anchor:** `<file>:<line>` at tag `v6.8` (and tested on Fedora/Ubuntu/Arch kernels in K7)
- **Confidence tag:** `[H]` verified against kernel source + VM / `[M]` verified against source only / `[L]` unverified

## 2. Kernel Reads & CO-RE Behaviour
| Kernel struct / field | Read method (`BPF_CORE_READ` / arg) | Behaviour if absent on older/newer kernel |
|---|---|---|
| e.g. `task_struct->group_leader->start_boottime` | `BPF_CORE_READ` | Load fails loudly; recorded in `sensor_hello.hooks_failed` |

## 3. Emitted Record & Volume
- **Record type(s):** `<type>` (matches `schema/sensor-record.schema.json`)
- **Expected rate (idle / heavy build / flood):** `<N>/s`
- **In-kernel summarisation / map sizing:** `<map type, max_entries, flush interval>`
- **Truncation bounds:** `<max path/argv bytes and truncated[] tags emitted>`

## 4. Failure & Loss Behaviour
- **Ring buffer full:** increments monotonic `ringbuf_drops_total` (never stalls host)
- **Map full / lookup miss:** increments monotonic `map_drops_total`
- **Attach failure:** logged and listed in `sensor_hello.hooks_failed`

## 5. Observe-Only & Verifier Verification
- **`tools/check_bpf_helpers.py` output:** paste exact command + `OK` output
- **Verifier log summary:** instruction count, stack usage (bytes / 512 max), kernel version tested
