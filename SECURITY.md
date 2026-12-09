# Security Policy

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Use GitHub's **Private Vulnerability Reporting** on this repository (`Security` tab -> `Report a vulnerability`) so the issue can be triaged and patched before disclosure.

Include:
- A description of the issue and the affected component (`locard/`, `sensor/`, or configuration).
- Steps to reproduce or a minimal proof of concept.
- Any suggested fix or mitigation.

You can expect an acknowledgement within 5 business days.

## Supported Versions

Locard is currently pre-1.0 (`0.1.x`). Security fixes are applied to the `main` branch.

## Security Model and Trust Boundaries

- **Observe-only eBPF:** Programs under [`sensor/bpf/`](sensor/bpf/) are read-only observers. Enforcement helpers (such as `bpf_send_signal`, `bpf_override_return`, and `bpf_probe_write_user`) and LSM hooks are banned and rejected at the ELF64 bytecode level by [`sensor/scripts/check_bpf_helpers.py`](sensor/scripts/check_bpf_helpers.py).
- **Privacy boundary:** Locard never reads prompts, file contents, or environment variable values from monitored processes. Sensitive file matches are reported by label, and outgoing process names are pseudonymised via [`config/wire_identities.toml`](config/wire_identities.toml).
- **Monitor-only default:** Process freezing (`SIGSTOP`) is disabled by default (`--dry-run` is on and `freeze = false` in [`config/response.toml`](config/response.toml)).
- **Scope:** Locard is a detection sensor, not a containment sandbox or kernel hardening layer. A root-privileged attacker on the host can evade or stop user-space monitoring.
