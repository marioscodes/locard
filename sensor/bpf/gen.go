// Package bpf holds Locard's observe-only eBPF C programs and bpf2go bindings.
package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -no-strip -cflags "-O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu" -target bpfel Noop noop.bpf.c
