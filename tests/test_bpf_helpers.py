"""Tests for K1 observe-only BPF helper-allowlist and section gate (sensor/scripts/check_bpf_helpers.py).

Card: planning/K1-sensor-scaffold.md (items 1-6, hardened after Codex + Claude review).
"""

from __future__ import annotations

import os
import platform
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CHECKER = REPO_ROOT / "sensor" / "scripts" / "check_bpf_helpers.py"
NOOP_BPF_C = REPO_ROOT / "sensor" / "bpf" / "noop.bpf.c"

# ELF64 constants (from ELF64 spec / linux/elf.h; sure: verified).
EM_BPF = 247
EM_X86_64 = 62
ET_REL = 1
ET_EXEC = 2
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHT_NOBITS = 8
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHF_COMPRESSED = 0x800

# eBPF instruction encoding: BPF_JMP | BPF_CALL = 0x85, src_reg = 0 -> kernel helper call.
BPF_CALL_HELPER = 0x85
BPF_EXIT_INSN = 0x95


def _bpf_insn(opcode: int, regs: int = 0, off: int = 0, imm: int = 0) -> bytes:
    return struct.pack("<BBhi", opcode, regs, off, imm)


def _make_bpf_elf(
    section_name: str,
    helper_ids: list[int],
    *,
    e_type: int = ET_REL,
    e_machine: int = EM_BPF,
    code_sh_type: int = SHT_PROGBITS,
    code_sh_flags: int = SHF_ALLOC | SHF_EXECINSTR,
    code_sh_offset_override: int | None = None,
) -> bytes:
    """Build a minimal little-endian ELF64 BPF object with one code section."""
    code = b"".join(_bpf_insn(BPF_CALL_HELPER, imm=hid) for hid in helper_ids) + _bpf_insn(BPF_EXIT_INSN)

    shstrtab = b"\x00" + section_name.encode("ascii") + b"\x00.shstrtab\x00"
    sec_name_off = 1
    shstr_name_off = 1 + len(section_name) + 1

    ehdr_size = 64
    shdr_size = 64
    code_off = ehdr_size
    shstr_off = code_off + len(code)
    pad = (8 - (shstr_off + len(shstrtab)) % 8) % 8
    shoff = shstr_off + len(shstrtab) + pad

    e_ident = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])  # ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ELFOSABI_NONE
        + b"\x00" * 8
    )
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        e_type,
        e_machine,
        1,
        0,
        0,
        shoff,
        0,
        ehdr_size,
        0,
        0,
        shdr_size,
        3,
        2,
    )

    sh_null = b"\x00" * shdr_size
    sh_code = struct.pack(
        "<IIQQQQIIQQ",
        sec_name_off,
        code_sh_type,
        code_sh_flags,
        0,
        code_off if code_sh_offset_override is None else code_sh_offset_override,
        len(code),
        0,
        0,
        8,
        0,
    )
    sh_str = struct.pack(
        "<IIQQQQIIQQ",
        shstr_name_off,
        SHT_STRTAB,
        0,
        0,
        shstr_off,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    return ehdr + code + shstrtab + (b"\x00" * pad) + sh_null + sh_code + sh_str


def _run_checker(*paths: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER), *(str(p) for p in paths)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_allows_known_observe_only_helpers(tmp_path: Path) -> None:
    """Item 1: observe-only helpers (boot_ns=125, sock_cookie=46, ringbuf_reserve=131) pass."""
    obj = tmp_path / "ok.bpf.o"
    obj.write_bytes(_make_bpf_elf("tracepoint/sched/sched_process_exec", [125, 46, 131]))
    res = _run_checker(obj)
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    ("helper_id", "helper_name"),
    [
        (36, "bpf_probe_write_user"),
        (58, "bpf_override_return"),
        (109, "bpf_send_signal"),
        (117, "bpf_send_signal_thread"),
    ],
)
def test_rejects_banned_enforcement_helpers(
    tmp_path: Path, helper_id: int, helper_name: str
) -> None:
    """Item 2: each banned enforcement helper fails with its name in stderr."""
    obj = tmp_path / f"bad_{helper_id}.bpf.o"
    obj.write_bytes(_make_bpf_elf("kprobe/do_sys_openat2", [125, helper_id]))
    res = _run_checker(obj)
    assert res.returncode != 0
    assert helper_name in res.stderr


@pytest.mark.parametrize("helper_id", [5, 999])
def test_rejects_unknown_unlisted_helper(tmp_path: Path, helper_id: int) -> None:
    """Item 3: unlisted helpers (including bpf_ktime_get_ns=5 and unknown IDs) fail."""
    obj = tmp_path / f"unlisted_{helper_id}.bpf.o"
    obj.write_bytes(_make_bpf_elf("tracepoint/sched/sched_process_exec", [helper_id]))
    res = _run_checker(obj)
    assert res.returncode != 0
    assert str(helper_id) in res.stderr


@pytest.mark.parametrize(
    "section",
    [
        "lsm/bprm_check_security",
        "lsm.s/file_open",
        "lsm",
        "?lsm/file_open",
        "fmod_ret/security_file_open",
        "xdp",
        "tc",
        "cgroup/connect4",
    ],
)
def test_rejects_disallowed_sections(tmp_path: Path, section: str) -> None:
    """Item 4: non-observe-only sections (lsm, ?lsm, fmod_ret, xdp, tc, cgroup) fail closed."""
    obj = tmp_path / "disallowed.bpf.o"
    obj.write_bytes(_make_bpf_elf(section, []))
    res = _run_checker(obj)
    assert res.returncode != 0
    assert "disallowed executable section" in res.stderr.lower()


@pytest.mark.parametrize(
    "payload",
    [
        b"not an elf file",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 10,  # truncated ELF header
        _make_bpf_elf("tracepoint/sched/sched_process_exec", [125])[:70],  # truncated shdr
        _make_bpf_elf("tracepoint/sched/sched_process_exec", [125], e_machine=EM_X86_64),  # wrong e_machine
        _make_bpf_elf("tracepoint/sched/sched_process_exec", [125], e_type=ET_EXEC),  # wrong e_type
        _make_bpf_elf(
            "tracepoint/sched/sched_process_exec",
            [125],
            code_sh_type=SHT_NOBITS,
            code_sh_offset_override=999999,
        ),  # executable SHT_NOBITS past EOF
        _make_bpf_elf(
            "tracepoint/sched/sched_process_exec",
            [125],
            code_sh_flags=SHF_ALLOC | SHF_EXECINSTR | SHF_COMPRESSED,
        ),  # compressed executable section
        _make_bpf_elf("tracepoint/sched/sched_process_exec", [125], code_sh_flags=SHF_ALLOC),  # 0 exec sections
    ],
)
def test_rejects_non_bpf_or_truncated_elf(tmp_path: Path, payload: bytes) -> None:
    """Item 5: malformed, unsupported, or wrong-machine ELF files fail cleanly without traceback."""
    obj = tmp_path / "corrupt.bpf.o"
    obj.write_bytes(payload)
    res = _run_checker(obj)
    assert res.returncode != 0
    assert "Traceback" not in res.stderr


def test_compiled_noop_bpf_object_passes(tmp_path: Path) -> None:
    """Item 6: sensor/bpf/noop.bpf.c compiles with clang -target bpf and passes the helper gate."""
    clang = shutil.which("clang")
    if not clang:
        pytest.skip("clang not installed")
    if not Path("/usr/include/bpf/bpf_helpers.h").is_file():
        pytest.skip("libbpf headers (/usr/include/bpf/bpf_helpers.h) not installed")
    assert NOOP_BPF_C.is_file(), f"missing {NOOP_BPF_C}"
    out_obj = tmp_path / "noop.bpf.o"
    cmd = [clang, "-target", "bpf", "-O2", "-g"]
    multiarch_inc = Path(f"/usr/include/{platform.machine()}-linux-gnu")
    if multiarch_inc.is_dir():
        cmd.append(f"-I{multiarch_inc}")
    cmd.extend(["-c", str(NOOP_BPF_C), "-o", str(out_obj)])
    comp = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        env={**os.environ, "CCACHE_DISABLE": "1"},
        check=False,
    )
    assert comp.returncode == 0, comp.stderr
    res = _run_checker(out_obj)
    assert res.returncode == 0, res.stderr
