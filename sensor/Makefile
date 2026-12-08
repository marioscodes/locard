# Build and verify Locard's observe-only eBPF sensor (Stage K1+).
# Requires: clang, go, libbpf-devel (for <bpf/bpf_helpers.h>), python3.

CLANG ?= clang
GO ?= go
PYTHON ?= python3
MULTIARCH_INC := /usr/include/$(shell uname -m)-linux-gnu
BPF_CFLAGS ?= -target bpf -O2 -g -Wall -Werror $(if $(wildcard $(MULTIARCH_INC)),-I$(MULTIARCH_INC),)

.PHONY: all generate check-helpers build test clean

all: generate check-helpers build

generate:
	CCACHE_DISABLE=1 CGO_ENABLED=0 $(GO) generate ./...

check-helpers: generate
	$(PYTHON) ../tools/check_bpf_helpers.py bpf/*_bpfel.o

build:
	CGO_ENABLED=0 $(GO) build -o bin/locard-sensor ./cmd/locard-sensor

test:
	CGO_ENABLED=0 $(GO) test -v ./...

clean:
	rm -rf bin bpf/*.bpf.o
