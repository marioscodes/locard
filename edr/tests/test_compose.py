"""Tests for EDR Docker Compose services, demo config overlay, and capability docs (T25)."""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from sentinel_edr.enroll import load_ai_signal_rules
from sentinel_edr.pipeline import Pipeline

EDR_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = EDR_ROOT.parent
COMPOSE_PATH = EDR_ROOT / "compose.yaml"
DEMO_CONFIG_DIR = EDR_ROOT / "demo" / "config"
MAIN_CONFIG_DIR = EDR_ROOT / "config"
README_PATH = EDR_ROOT / "README.md"
AGENT_SIM_DOCKERFILE = EDR_ROOT / "demo" / "agent-sim" / "Dockerfile"
AGENT_SIM_LOOP = EDR_ROOT / "demo" / "agent-sim" / "loop.sh"

TRACEE_CAPABILITIES = ("SYS_ADMIN", "SYS_RESOURCE", "NET_ADMIN", "SYSLOG")
TEST_AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"


def _load_compose() -> dict[str, Any]:
    data = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data



def _command_str(service: dict[str, Any]) -> str:
    cmd = service.get("command", "")
    if isinstance(cmd, list):
        return " ".join(str(part) for part in cmd)
    return str(cmd)


def _env_dict(service: dict[str, Any]) -> dict[str, str]:
    env = service.get("environment")
    if isinstance(env, dict):
        return {str(k): "" if v is None else str(v) for k, v in env.items()}
    if isinstance(env, list):
        out: dict[str, str] = {}
        for item in env:
            key, _, value = str(item).partition("=")
            out[key] = value
        return out
    return {}


def _parse_volume(entry: str | dict[str, Any]) -> tuple[str, str, bool]:
    """Return ``(source, target, read_only)`` for a Compose short or long volume mount."""
    if isinstance(entry, dict):
        return (
            str(entry.get("source", "")),
            str(entry.get("target", "")),
            bool(entry.get("read_only", False)),
        )
    parts = str(entry).split(":")
    assert len(parts) >= 2, f"unexpected volume spec: {entry!r}"
    source, target = parts[0], parts[1]
    modes = parts[2].split(",") if len(parts) >= 3 else []
    return source, target, "ro" in modes


def test_default_services_have_no_privileges() -> None:
    services = _load_compose()["services"]
    for name in ("edr", "agent-sim", "edr-mock-ai"):  # E123 rename
        assert name in services, f"missing service {name!r}"
        svc = services[name]
        assert not svc.get("privileged")
        assert not svc.get("cap_add")
        assert svc.get("pid") != "host"
        assert not svc.get("security_opt")
        assert not svc.get("devices")


def test_edr_shares_agent_sim_pid_namespace() -> None:
    services = _load_compose()["services"]
    edr = services["edr"]
    sim = services["agent-sim"]

    assert edr.get("user") is not None
    assert sim.get("user") is not None
    assert str(edr["user"]) == str(sim["user"])


def test_edr_pid_mode_defaults_to_agent_sim() -> None:
    """T39c: raw YAML (no interpolation); host PID namespace only when EDR_PID_MODE=host."""
    edr = _load_compose()["services"]["edr"]
    assert edr.get("pid") == "${EDR_PID_MODE:-service:agent-sim}"


def test_pid_mode_override_documented() -> None:
    """T39c: README documents the PID-mode override (`EDR_PID_MODE`, value `host`), the freeze and its recovery.

    D1: the literal `EDR_PID_MODE=host` command left the README because the compose demo runs
    --dry-run, where the freeze cannot trigger; the variable and its `host` value stay documented.
    """
    text = README_PATH.read_text(encoding="utf-8")
    assert re.search(r"EDR_PID_MODE[^\n]*`host`", text), "README.md must document EDR_PID_MODE's `host` value"
    for needle in ("--profile ebpf", "SIGSTOP", "thaw"):
        assert needle in text, f"README.md missing {needle!r}"


def test_tracee_is_opt_in_with_four_caps() -> None:
    services = _load_compose()["services"]
    tracee = services["tracee"]

    assert tracee.get("profiles") == ["ebpf"]
    assert not tracee.get("privileged")
    caps = tracee.get("cap_add")
    assert isinstance(caps, list)
    assert len(caps) == len(TRACEE_CAPABILITIES)
    assert set(caps) == set(TRACEE_CAPABILITIES)


def test_tracee_writes_regular_file_on_shared_volume() -> None:
    data = _load_compose()
    services = data["services"]
    compose_volumes = set((data.get("volumes") or {}).keys())

    tracee = services["tracee"]
    edr = services["edr"]

    cmd_str = _command_str(tracee)
    match = re.search(r"--output(?:=|\s+)json:(/out/[^\s'\"]+\.ndjson)(?=\s|$)", cmd_str)
    assert match is not None, f"Tracee command missing --output json:/out/...ndjson: {cmd_str!r}"

    tracee_vols = [_parse_volume(v) for v in tracee.get("volumes", [])]
    out_sources = [
        src for src, tgt, ro in tracee_vols if tgt == "/out" and not ro and src in compose_volumes
    ]
    assert out_sources, f"Tracee must mount a named volume read-write at /out: {tracee_vols!r}"
    shared_vol = out_sources[0]

    edr_vols = [_parse_volume(v) for v in edr.get("volumes", [])]
    assert any(src == shared_vol and ro for src, _tgt, ro in edr_vols), (
        f"edr must mount shared volume {shared_vol!r} read-only: {edr_vols!r}"
    )


def test_tracee_image_pinned() -> None:
    tracee = _load_compose()["services"]["tracee"]
    image = tracee.get("image", "")
    assert isinstance(image, str) and ":" in image

    repo_tag = image.split("@", 1)[0]
    tag = repo_tag.rsplit(":", 1)[1]
    assert tag != ""
    assert tag != "latest"
    assert re.fullmatch(r"v?\d+\.\d+(?:\.\d+)*(?:-[A-Za-z0-9._-]+)?", tag) is not None


def test_edr_runs_standalone_dry_run() -> None:
    """Standalone repo: no server; edr prints each event as a JSON line (--dry-run)."""
    edr = _load_compose()["services"]["edr"]
    cmd_str = _command_str(edr)
    assert re.search(r"--dry-run(?=\s|$)", cmd_str) is not None
    assert "--server-url" not in cmd_str
    assert "SENTINEL_EDR_SERVER_URL" not in _env_dict(edr)


def test_demo_overlay_marks_mock_ai(tmp_path: Path) -> None:
    overlay_dir = tmp_path / "demo_config"
    overlay_dir.mkdir()
    for src in MAIN_CONFIG_DIR.iterdir():
        if src.is_file():
            (overlay_dir / src.name).write_bytes(src.read_bytes())
    for src in DEMO_CONFIG_DIR.iterdir():
        if src.is_file():
            (overlay_dir / src.name).write_bytes(src.read_bytes())

    assert {
        p.name
        for p in overlay_dir.iterdir()
        if p.is_file()
        and (
            not (MAIN_CONFIG_DIR / p.name).is_file()
            or p.read_bytes() != (MAIN_CONFIG_DIR / p.name).read_bytes()
        )
    } == {p.name for p in DEMO_CONFIG_DIR.iterdir() if p.is_file()}

    Pipeline(
        agent_id=TEST_AGENT_ID,
        policy_version=lambda: 1,
        config_dir=overlay_dir,
    )
    demo_rules = load_ai_signal_rules(
        path=overlay_dir / "ai_signals.toml",
        domains_path=overlay_dir / "ai_domains.toml",
    )
    main_rules = load_ai_signal_rules(
        path=MAIN_CONFIG_DIR / "ai_signals.toml",
        domains_path=MAIN_CONFIG_DIR / "ai_domains.toml",
    )

    assert demo_rules.ai_destination_for("edr-mock-ai") is not None
    assert main_rules.ai_destination_for("edr-mock-ai") is None
    assert "edr-mock-ai" not in (MAIN_CONFIG_DIR / "ai_domains.toml").read_text(encoding="utf-8")


def test_readme_lists_each_capability() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    lines = text.splitlines()

    for cap in TRACEE_CAPABILITIES:
        matching = [line for line in lines if cap in line]
        assert matching, f"README.md missing capability {cap}"
        has_reason = any(
            len([w for w in re.findall(r"[A-Za-z]{2,}", line.replace(cap, ""))]) >= 3
            for line in matching
        )
        assert has_reason, f"README.md mentions {cap} without an explanation/reason"


def test_mock_name_used_consistently() -> None:
    sim = _load_compose()["services"]["agent-sim"]
    mock_url = _env_dict(sim).get("MOCK_AI_URL", "")
    assert urlparse(mock_url).hostname == "edr-mock-ai"

    demo_rules = load_ai_signal_rules(
        path=MAIN_CONFIG_DIR / "ai_signals.toml",
        domains_path=DEMO_CONFIG_DIR / "ai_domains.toml",
    )
    assert demo_rules.ai_destination_for("edr-mock-ai") is not None
    assert demo_rules.ai_destination_for("mock-ai") is None


def test_edr_runs_live_source_auto() -> None:
    edr = _load_compose()["services"]["edr"]
    cmd_str = _command_str(edr)

    assert re.search(r"\brun\b", cmd_str) is not None
    assert re.search(r"--source(?:=|\s+)auto(?=\s|$)", cmd_str) is not None
    assert re.search(r"--dry-run(?=\s|$)", cmd_str) is not None
    assert "--source replay" not in cmd_str and "--source=replay" not in cmd_str
    assert "sleep infinity" not in cmd_str
    assert "while true" not in cmd_str


def test_decoys_and_state_shared_read_only() -> None:
    data = _load_compose()
    compose_volumes = set((data.get("volumes") or {}).keys())
    assert {"agent-home", "canary-state"} <= compose_volumes

    services = data["services"]
    sim = services["agent-sim"]
    edr = services["edr"]

    state_dir = _env_dict(sim).get("SENTINEL_EDR_STATE_DIR", "")
    assert state_dir, "agent-sim must set SENTINEL_EDR_STATE_DIR"
    edr_state_dir = _env_dict(edr).get("SENTINEL_EDR_STATE_DIR", "")

    sim_vols = {_parse_volume(v)[0]: _parse_volume(v)[1:] for v in sim.get("volumes", [])}
    edr_vols = {_parse_volume(v)[0]: _parse_volume(v)[1:] for v in edr.get("volumes", [])}

    assert "agent-home" in sim_vols and "agent-home" in edr_vols
    sim_home_tgt, sim_home_ro = sim_vols["agent-home"]
    edr_home_tgt, edr_home_ro = edr_vols["agent-home"]
    assert not sim_home_ro
    assert edr_home_ro
    assert sim_home_tgt == edr_home_tgt == "/home/agent"

    assert "canary-state" in sim_vols and "canary-state" in edr_vols
    sim_state_tgt, sim_state_ro = sim_vols["canary-state"]
    edr_state_tgt, edr_state_ro = edr_vols["canary-state"]
    assert not sim_state_ro
    assert edr_state_ro
    assert sim_state_tgt == state_dir
    assert edr_state_tgt == "/var/lib/sentinel-canaries"
    assert edr_state_tgt != edr_state_dir


def test_edr_state_private_and_writable() -> None:
    data = _load_compose()
    assert "edr-state" in (data.get("volumes") or {})

    services = data["services"]
    edr = services["edr"]
    edr_state_dir = _env_dict(edr).get("SENTINEL_EDR_STATE_DIR", "")
    assert edr_state_dir, "edr must set SENTINEL_EDR_STATE_DIR"

    edr_vols = {_parse_volume(v)[0]: _parse_volume(v)[1:] for v in edr.get("volumes", [])}
    assert "edr-state" in edr_vols
    target, read_only = edr_vols["edr-state"]
    assert target == edr_state_dir
    assert not read_only

    for name, svc in services.items():
        if name == "edr":
            continue
        mounted = {_parse_volume(v)[0] for v in svc.get("volumes", [])}
        assert "edr-state" not in mounted, f"{name} must not mount edr-state"


def test_planting_at_start_not_build() -> None:
    dockerfile_joined = AGENT_SIM_DOCKERFILE.read_text(encoding="utf-8").replace("\\\n", " ")
    for line in dockerfile_joined.splitlines():
        if re.match(r"^\s*RUN\b", line):
            assert "plant-canaries.sh" not in line, (
                f"Dockerfile must not run plant-canaries.sh at build time: {line!r}"
            )

    loop_text = AGENT_SIM_LOOP.read_text(encoding="utf-8")
    plant_idx = loop_text.find("plant-canaries.sh")
    scenario_idx = loop_text.find("agent_sim.py")
    assert plant_idx != -1, "loop.sh must invoke plant-canaries.sh at container start"
    assert scenario_idx != -1 and plant_idx < scenario_idx, (
        "loop.sh must plant canaries before running the first scenario"
    )

    loop_joined = loop_text.replace("\\\n", " ")
    plant_lines = [line for line in loop_joined.splitlines() if "plant-canaries.sh" in line]
    tokens = shlex.split(plant_lines[0])
    cmd_idx = next(i for i, tok in enumerate(tokens) if tok.endswith("plant-canaries.sh"))
    args = tokens[cmd_idx + 1 :]
    users: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--home-root":
            assert i + 1 < len(args), "--home-root requires a directory argument"
            i += 2
        elif arg.startswith("--home-root="):
            i += 1
        elif arg.startswith("-"):
            raise AssertionError(f"unsupported plant-canaries.sh option in loop.sh: {arg!r}")
        else:
            users.append(arg)
            i += 1
    assert "agent" in users, f"loop.sh must pass user 'agent' to plant-canaries.sh: {args!r}"


def test_edr_waits_for_planted_canaries() -> None:
    services = _load_compose()["services"]
    sim = services["agent-sim"]
    edr = services["edr"]

    hc = sim.get("healthcheck")
    assert isinstance(hc, dict) and hc.get("test"), "agent-sim must define a healthcheck"

    deps = edr.get("depends_on")
    assert isinstance(deps, dict) and isinstance(deps.get("agent-sim"), dict), (
        f"edr.depends_on must be a mapping with agent-sim condition: {deps!r}"
    )
    assert deps["agent-sim"].get("condition") == "service_healthy"


def test_edr_restarts_on_failure() -> None:
    edr = _load_compose()["services"]["edr"]
    assert edr.get("restart") == "unless-stopped"


def test_edr_reads_agent_sim_manifest() -> None:
    """T44 / E125 / E127: edr's manifest path is inside its read-only mount of agent-sim's state volume."""
    services = _load_compose()["services"]
    sim, edr = services["agent-sim"], services["edr"]

    manifest = _env_dict(edr).get("SENTINEL_EDR_CANARY_MANIFEST", "")
    assert manifest, "edr must set SENTINEL_EDR_CANARY_MANIFEST"

    edr_vols = {_parse_volume(v)[0]: _parse_volume(v)[1:] for v in edr.get("volumes", [])}
    assert "canary-state" in edr_vols
    edr_target, edr_ro = edr_vols["canary-state"]
    assert edr_ro
    assert manifest == f"{edr_target}/canaries.json"

    sim_state_dir = _env_dict(sim).get("SENTINEL_EDR_STATE_DIR", "")
    sim_vols = {_parse_volume(v)[0]: _parse_volume(v)[1:] for v in sim.get("volumes", [])}
    assert "canary-state" in sim_vols
    sim_target, sim_ro = sim_vols["canary-state"]
    assert not sim_ro
    assert sim_target == sim_state_dir


def test_agent_sim_image_can_plant() -> None:
    """T44: plant-canaries.sh puts /opt/plant/edr on PYTHONPATH, so the image needs the package there."""
    joined = AGENT_SIM_DOCKERFILE.read_text(encoding="utf-8").replace("\\\n", " ")
    copies: list[tuple[list[str], str]] = []
    for line in joined.splitlines():
        if re.match(r"^\s*COPY\b", line):
            parts = [p for p in shlex.split(line)[1:] if not p.startswith("--")]
            copies.append((parts[:-1], parts[-1].rstrip("/")))

    assert any(
        "edr/sentinel_edr" in (s.rstrip("/") for s in sources) and dest == "/opt/plant/edr/sentinel_edr"
        for sources, dest in copies
    ), f"no COPY of edr/sentinel_edr to /opt/plant/edr/sentinel_edr: {copies!r}"
    assert any(
        "edr/config/canaries.toml" in sources and dest == "/opt/plant/edr/config/canaries.toml"
        for sources, dest in copies
    )


def test_edr_passes_enroll_code() -> None:
    """T51 / T43 follow-up: the enrollment code reaches the edr container from the host's ENROLL_CODE."""
    edr = _load_compose()["services"]["edr"]
    env = _env_dict(edr)
    assert "SENTINEL_ENROLL_CODE" in env, "edr must set SENTINEL_ENROLL_CODE"
    assert env["SENTINEL_ENROLL_CODE"] == "${ENROLL_CODE:-}"


def test_tracee_policy_mount_selinux_label() -> None:
    """T51: on SELinux hosts the policy bind mount needs ``z`` (``:z`` or ``:ro,z``)."""
    tracee = _load_compose()["services"]["tracee"]
    policy_mounts = [
        str(v) for v in tracee.get("volumes", []) if isinstance(v, str) and ":/policies" in v
    ]
    assert len(policy_mounts) == 1, f"expected one /policies bind mount: {policy_mounts!r}"
    assert re.search(r":(?:z|ro,z)$", policy_mounts[0]) is not None, policy_mounts[0]


# ---- T70: one-shot labelled replay in the default stack (E88) ----

EDR_DOCKERFILE = EDR_ROOT / "Dockerfile"
REPLAY_SAMPLE = REPO_ROOT / "eval" / "edr" / "samples" / "claude-taint-sample.ndjson"
SCHEMA_DIR = EDR_ROOT / "schema"
SCHEMA_BASE = "https://sentinel-edr.example/schema/"


def _image_files() -> set[str]:
    """Absolute in-image paths of files the edr Dockerfile copies (WORKDIR /app, file sources only)."""
    joined = EDR_DOCKERFILE.read_text(encoding="utf-8").replace("\\\n", " ")
    out: set[str] = set()
    for line in joined.splitlines():
        if re.match(r"^\s*COPY\b", line):
            parts = [p for p in shlex.split(line)[1:] if not p.startswith("--")]
            dest = parts[-1]
            if not dest.startswith("/"):
                dest = "/app/" + dest.removeprefix("./")
            for src in parts[:-1]:
                if dest.endswith("/"):
                    out.add(dest + Path(src).name)
                elif (REPO_ROOT / src).is_file():
                    out.add(dest)
    return out


def test_replay_service_unprivileged() -> None:
    services = _load_compose()["services"]
    assert "edr-replay" in services, "missing service 'edr-replay'"
    svc = services["edr-replay"]
    assert not svc.get("privileged")
    assert "pid" not in svc
    assert not svc.get("cap_add")
    assert "profiles" not in svc, "edr-replay must run by default (no profile)"


def test_replay_service_one_shot_and_named() -> None:
    data = _load_compose()
    services = data["services"]
    assert "edr-replay" in services, "missing service 'edr-replay'"
    svc = services["edr-replay"]

    assert svc.get("restart") == "no"  # YAML: the string "no" must be quoted, not boolean False
    assert "replay" in str(svc.get("hostname", ""))
    assert svc.get("image") == "sentinel-edr" or svc.get("build"), "same image as edr"

    cmd = _command_str(svc)
    assert re.search(r"--source(?:=|\s+)replay(?=\s|$)", cmd) is not None, cmd
    assert re.search(r"--dry-run(?=\s|$)", cmd) is not None, cmd
    assert "--server-url" not in cmd
    assert "depends_on" not in svc, "edr-replay needs no server to wait for"
    match = re.search(r"--replay(?:=|\s+)(\S+)", cmd)
    assert match is not None, f"command missing --replay <file>: {cmd!r}"
    assert match.group(1) in _image_files(), (
        f"--replay target {match.group(1)!r} is not copied into the image: {sorted(_image_files())}"
    )

    state_dir = _env_dict(svc).get("SENTINEL_EDR_STATE_DIR", "")
    assert state_dir, "edr-replay must set SENTINEL_EDR_STATE_DIR"
    compose_volumes = set((data.get("volumes") or {}).keys())
    vols = [_parse_volume(v) for v in svc.get("volumes", [])]
    own = [src for src, tgt, ro in vols if tgt == state_dir and not ro and src in compose_volumes]
    assert own, f"edr-replay needs its own named writable state volume at {state_dir!r}: {vols!r}"
    for name, other in services.items():
        if name != "edr-replay":
            assert own[0] not in {_parse_volume(v)[0] for v in other.get("volumes", [])}, (
                f"{name} must not share volume {own[0]!r}"
            )


def test_replay_sample_yields_taint() -> None:
    import json

    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry, Resource

    from sentinel_edr.reader import replay

    resources = [
        (SCHEMA_BASE + p.name, Resource.from_contents(json.loads(p.read_text(encoding="utf-8"))))
        for p in SCHEMA_DIR.glob("*.schema.json")
    ]
    validator = Draft202012Validator(
        {"$ref": SCHEMA_BASE + "event.schema.json#"},
        registry=Registry().with_resources(resources),
        format_checker=FormatChecker(),
    )

    pipeline = Pipeline(agent_id=TEST_AGENT_ID, policy_version=lambda: 1)
    events = replay(REPLAY_SAMPLE)
    payloads: list[dict] = []
    for ev in events:
        payloads.extend(pipeline.feed(ev))
    if events:
        payloads.extend(pipeline.tick(events[-1].ts_ns))

    assert [p for p in payloads if p["event_type"] == "taint_flow"], "no taint_flow from the sample"
    for p in payloads:
        validator.validate(p)


def test_each_image_built_by_one_service() -> None:
    """T71: concurrent builds of one image tag race in containerd's unpack."""
    services = _load_compose()["services"]
    builders: dict[str, list[str]] = {}
    for name, service in services.items():
        image = service.get("image")
        if image is not None and "build" in service:
            builders.setdefault(str(image), []).append(name)
    too_many = {image: names for image, names in builders.items() if len(names) > 1}
    assert not too_many, f"image tags built by more than one service: {too_many}"


def test_shared_image_services_never_pull() -> None:
    """T71: services reusing sentinel-edr must not build it or try docker.io.

    Exactly one service (the builder) may lack pull_policy: never; every other
    service with this image has pull_policy: never and no build section.
    """
    services = _load_compose()["services"]
    sharers = {n: s for n, s in services.items() if s.get("image") == "sentinel-edr"}
    non_never = [n for n, s in sharers.items() if s.get("pull_policy") != "never"]
    assert len(non_never) <= 1, f"only the builder may omit pull_policy: never: {non_never}"
    for name, service in sharers.items():
        if name not in non_never:
            assert "build" not in service, f"{name} has build and pull_policy: never"


# ---- T76: three fictional demo AI services (E173) ----------------------------------------

DEMO_MOCKS = {
    "edr-mock-ai": "Demo LLM API",
    "edr-mock-code": "Demo Code Assistant",
    "edr-mock-chat": "Demo Chat Assistant",
}


def test_three_demo_mock_services() -> None:
    services = _load_compose()["services"]
    reference = services["edr-mock-ai"]
    for name in DEMO_MOCKS:
        assert name in services, f"missing demo mock service {name}"
        svc = services[name]
        assert svc.get("image") == "sentinel-edr"
        assert svc.get("pull_policy") == "never"
        assert _command_str(svc) == _command_str(reference)
        assert svc.get("sysctls") == reference.get("sysctls")
        for forbidden in ("privileged", "cap_add", "ports"):
            assert forbidden not in svc, f"{name} must not set {forbidden}"


def test_agent_sim_waits_for_all_mocks() -> None:
    deps = _load_compose()["services"]["agent-sim"].get("depends_on")
    names = set(deps) if isinstance(deps, (list, dict)) else set()
    assert set(DEMO_MOCKS) <= names


def test_agent_sim_rotates_mock_urls() -> None:
    env = _env_dict(_load_compose()["services"]["agent-sim"])
    urls = env.get("MOCK_AI_URLS", "").split()
    assert {urlparse(u).hostname for u in urls} == set(DEMO_MOCKS)
    assert len(urls) == len(DEMO_MOCKS)
    loop = AGENT_SIM_LOOP.read_text(encoding="utf-8")
    assert re.search(r"urls=\(\$\{MOCK_AI_URLS:-", loop), "loop.sh must build urls from MOCK_AI_URLS"
    assert re.search(r'--base-url\s+"\$\{urls\[', loop), "loop.sh must pass a rotating --base-url"


def test_demo_overlay_names_each_mock() -> None:
    demo_rules = load_ai_signal_rules(
        path=MAIN_CONFIG_DIR / "ai_signals.toml",
        domains_path=DEMO_CONFIG_DIR / "ai_domains.toml",
    )
    main_rules = load_ai_signal_rules(
        path=MAIN_CONFIG_DIR / "ai_signals.toml",
        domains_path=MAIN_CONFIG_DIR / "ai_domains.toml",
    )
    vendors = {}
    for host, vendor in DEMO_MOCKS.items():
        assert demo_rules.ai_destination_for(host) == host
        vendors[host] = demo_rules.vendor_for(host)
        assert main_rules.ai_destination_for(host) is None
    assert vendors == DEMO_MOCKS
    assert all(v.startswith("Demo ") for v in vendors.values())


# ---- P7: throwaway identity key in the compose demo ----------------------------------------

ID_KEY_ENV = "SENTINEL_EDR_ID_KEY"
_ID_KEY_VALUE = re.compile(r"\$\{SENTINEL_EDR_ID_KEY:-(?P<default>[^}]+)\}")


def _demo_id_key_default() -> str:
    """The default of the edr service's `${SENTINEL_EDR_ID_KEY:-<default>}`, or fail with a clear message."""
    value = _env_dict(_load_compose()["services"]["edr"]).get(ID_KEY_ENV, "")
    match = _ID_KEY_VALUE.fullmatch(value)
    assert match is not None, f"edr must set {ID_KEY_ENV} to ${{{ID_KEY_ENV}:-<default>}}, got {value!r}"
    return match.group("default")


def test_demo_id_key_set_and_overridable() -> None:
    """P7 item 1: edr and edr-replay set SENTINEL_EDR_ID_KEY to exactly ${SENTINEL_EDR_ID_KEY:-<default>}."""
    services = _load_compose()["services"]
    default = _demo_id_key_default()
    for name in ("edr", "edr-replay"):
        value = _env_dict(services[name]).get(ID_KEY_ENV)
        assert value == f"${{{ID_KEY_ENV}:-{default}}}", f"{name}: {value!r}"


def test_demo_id_key_default_is_fake_and_valid() -> None:
    """P7 item 2: the default says demo and not-a-secret, and load_key accepts it as >= 32 bytes."""
    from sentinel_edr.wire_names import load_key

    default = _demo_id_key_default()
    assert "demo" in default and "not-a-secret" in default
    key = load_key({ID_KEY_ENV: default}, None)
    assert isinstance(key, bytes) and len(key) >= 32
    assert key == default.encode("utf-8")


def test_demo_id_key_only_on_edr_services() -> None:
    """P7 item 3: no service other than edr and edr-replay sets SENTINEL_EDR_ID_KEY."""
    for name, svc in _load_compose()["services"].items():
        if name not in ("edr", "edr-replay"):
            assert ID_KEY_ENV not in _env_dict(svc), f"{name} must not set {ID_KEY_ENV}"


def test_demo_id_key_hides_unknown_name_with_hash() -> None:
    """P7 item 4: with the demo key, python3:agent_sim becomes a keyed hash, not python3:? or the name."""
    from sentinel_edr.wire_names import load_key, load_known, pseudonymise

    key = load_key({ID_KEY_ENV: _demo_id_key_default()}, None)
    wire = pseudonymise("python3:agent_sim", key, load_known())  # same loader the sensor calls
    assert wire != "python3:?"
    assert "agent_sim" not in wire
