//go:build ignore

// SPDX-License-Identifier: Apache-2.0
// Minimal observe-only BPF scaffold program (Stage K1).
//
// Proves the clang/bpf2go toolchain and the observe-only helper-allowlist CI gate
// without attaching any hook by default. Calls only bpf_ktime_get_boot_ns() (helper 125).

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("tracepoint/sched/sched_process_exec")
int locard_noop_exec(void *ctx)
{
    (void)ctx;
    // Observe-only timestamp read using CLOCK_BOOTTIME (C1 Q3: never CLOCK_MONOTONIC).
    volatile __u64 ts = bpf_ktime_get_boot_ns();
    (void)ts;
    return 0;
}
