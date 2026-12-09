# Single entry point for Python tests, linting, custom eBPF sensor, and Docker checks.
PYTHON ?= python3

.PHONY: help test test-core test-tui lint sensor docker

help:
	@echo "Targets:"
	@echo "  make test       Run full Python test suite (core + TUI)"
	@echo "  make test-core  Run non-TUI Python tests"
	@echo "  make test-tui   Run Textual TUI tests"
	@echo "  make lint       Run ruff (Python) and gofmt / go vet (Go)"
	@echo "  make sensor     Compile BPF objects, verify observe-only helpers, test and build Go sensor"
	@echo "  make docker     Build the Docker images (locard and agent-sim)"

test:
	$(PYTHON) -m pytest -q

test-core:
	$(PYTHON) -m pytest -q --ignore-glob='tests/test_tui*.py'

test-tui:
	$(PYTHON) -m pytest -q tests/test_tui*.py

lint:
	ruff check locard sensor/scripts demo tests
	$(MAKE) -C sensor lint

sensor:
	$(MAKE) -C sensor check-helpers lint test build

docker:
	docker build -t locard:local .
	docker build -t locard-agent-sim:local -f demo/agent-sim/Dockerfile .
