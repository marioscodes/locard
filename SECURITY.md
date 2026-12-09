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
- **Privacy boundary:** Locard never records or transmits prompts, file contents, or environment variable values from monitored processes. The `/proc` source reads `/proc/<pid>/environ` only to match listed AI key names (values are discarded), and model-file detection reads at most an 8-byte magic header. Sensitive file matches are reported by label. Process names not on the public allowlist in [`config/wire_identities.toml`](config/wire_identities.toml) are replaced by an HMAC-SHA256 hash under a per-deployment key (`LOCARD_ID_KEY` or `id_key_file`), or by `?` when no key is set; a listed prefix such as `python3:` is kept.
- **Monitor-only default:** Process freezing (`SIGSTOP`) is disabled by default (`--dry-run` is on and `freeze = false` in [`config/response.toml`](config/response.toml)).
- **Scope:** Locard is a detection sensor, not a containment sandbox or kernel hardening layer. A root-privileged attacker on the host can evade or stop user-space monitoring.
