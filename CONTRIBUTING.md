# Contributing to Locard

Thanks for your interest in contributing.

## Development Setup

Locard requires Linux and Python 3.11+. Core `locard/` uses the Python standard library only; tests, linting, and the terminal UI are optional extras.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[test,tui,dev]'
```

Use the root [`Makefile`](Makefile) as the single entry point for checks:

```bash
make test       # run the Python test suite
make lint       # run ruff (Python) and gofmt / go vet (Go)
make sensor     # generate BPF objects, verify observe-only helpers, test and build Go sensor
```

For the full engineering workflow, coding conventions, and hard rules (including how AI-assisted contributions are reviewed), read [`AGENTS.md`](AGENTS.md).

## Pull Requests

- Work on a dedicated branch; do not open PRs directly from `main`. The maintainer also works on branches and merges to `main` once CI passes.
- Keep changes focused and test-driven: add or update tests for every behaviour change.
- **Core modules** (`locard/detectors/`, `locard/fusion.py`, `locard/stats.py`, `sensor/bpf/`, and the Go loader) require maintainer review before merge.
- **eBPF changes** under `sensor/bpf/` must be **one hook per PR** (~100–200 lines), pass `make -C sensor check-helpers`, and include a completed copy of [`sensor/REVIEW_TEMPLATE.md`](sensor/REVIEW_TEMPLATE.md) in the PR description.
- Adding a new runtime dependency requires maintainer approval.

## Developer Certificate of Origin (DCO)

Contributions from anyone other than the maintainer must include a `Signed-off-by:` trailer certifying that you have the right to submit the work under the project's [Apache 2.0 License](LICENSE). Commits made before December 2026 predate this policy.

```bash
git commit -s -m "your commit message"
```

This adds:

```text
Signed-off-by: Your Name <you@example.com>
```

## Security Issues

Do not report security vulnerabilities in public issues or pull requests. See [`SECURITY.md`](SECURITY.md).
