# Build and verify Locard's observe-only eBPF sensor (Stage K1+).
# Requires: clang, go, libbpf-devel (for <bpf/bpf_helpers.h>), python3.

CLANG ?= clang
GO ?= go
PYTHON ?= python3
MULTIARCH_INC := /usr/include/$(shell uname -m)-linux-gnu
BPF_CFLAGS ?= -target bpf -O2 -g -Wall -Werror $(if $(wildcard $(MULTIARCH_INC)),-I$(MULTIARCH_INC),)

.PHONY: all generate check-helpers lint build test clean

all: generate check-helpers build

generate:
	CCACHE_DISABLE=1 CGO_ENABLED=0 $(GO) generate ./...

check-helpers: generate
	$(PYTHON) scripts/check_bpf_helpers.py bpf/*_bpfel.o

lint:
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files:"; echo "$$unformatted"; exit 1; \
	fi
	CGO_ENABLED=0 $(GO) vet ./...

build:
	CGO_ENABLED=0 $(GO) build -o bin/locard-sensor ./cmd/locard-sensor

test:
	CGO_ENABLED=0 $(GO) test -v ./...

clean:
	rm -rf bin bpf/*.bpf.o
