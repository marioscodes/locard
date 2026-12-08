#!/usr/bin/env python3
"""Observe-only BPF ELF bytecode gate (Stage K1).

Why built this way:
Parsing compiled ELF64 BPF objects directly in Python stdlib (rather than regex-scanning C
source) checks the exact kernel helper IDs and program section types emitted by clang into
executable BPF sections. Macros, header indirection, or conditional compilation cannot slip
a banned helper or mutating program type past it.

Checks enforced on every .bpf.o / *_bpfel.o file:
1. Valid little-endian ELF64 relocatable object (ET_REL) with e_machine == EM_BPF (247),
   standard section numbering (no SHN_XINDEX / e_shnum == 0), and valid SHT_STRTAB .shstrtab.
2. At least one executable BPF section; no executable SHT_NOBITS or SHF_COMPRESSED sections.
3. Strict observe-only section allowlist: every executable section name must start with an
   approved observe-only prefix (tracepoint/, tp/, tp_btf/, raw_tp/, raw_tracepoint/,
   kprobe/, kretprobe/, fentry/, fexit/, iter/). Bare/optional LSM (?lsm, lsm, lsm.s,
   lsm_cgroup), fmod_ret, xdp, tc, and cgroup hooks all fail closed.
4. Every BPF_JMP | BPF_CALL (0x85) instruction with src_reg == 0 (kernel helper call)
   calls an ID in ALLOWED_HELPERS. Banned enforcement helpers are reported by name;
   unlisted helper IDs (including bpf_ktime_get_ns = 5) and unreviewed kfuncs (src_reg == 2)
   are rejected.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

# ELF64 constants (System V ABI / include/uapi/linux/elf.h; sure: verified).
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_REL = 1
EM_BPF = 247
SHT_STRTAB = 3
SHT_NOBITS = 8
SHF_EXECINSTR = 0x4
SHF_COMPRESSED = 0x800
SHN_LORESERVE = 0xFF00
EHDR_SIZE = 64
SHDR_SIZE = 64

# eBPF instruction constants (Documentation/bpf/standardization/instruction-set.rst; sure: verified).
BPF_INSN_SIZE = 8
BPF_JMP_CALL = 0x85  # BPF_CALL (0x80) | BPF_JMP (0x05)

# Observe-only kernel helper allowlist (include/uapi/linux/bpf.h enum bpf_func_id; sure: verified
# against host /usr/include/linux/bpf.h on Linux 7.3.5 / UAPI stable IDs).
# Note: bpf_ktime_get_ns (5) is intentionally omitted so hooks must use bpf_ktime_get_boot_ns (125).
ALLOWED_HELPERS: dict[int, str] = {
    1: "bpf_map_lookup_elem",
    2: "bpf_map_update_elem",
    3: "bpf_map_delete_elem",
    4: "bpf_probe_read",
    8: "bpf_get_smp_processor_id",
    14: "bpf_get_current_pid_tgid",
    15: "bpf_get_current_uid_gid",
    16: "bpf_get_current_comm",
    35: "bpf_get_current_task",
    45: "bpf_probe_read_str",
    46: "bpf_get_socket_cookie",
    80: "bpf_get_current_cgroup_id",
    107: "bpf_sk_storage_get",
    108: "bpf_sk_storage_delete",
    112: "bpf_probe_read_user",
    113: "bpf_probe_read_kernel",
    114: "bpf_probe_read_user_str",
    115: "bpf_probe_read_kernel_str",
    125: "bpf_ktime_get_boot_ns",
    130: "bpf_ringbuf_output",
    131: "bpf_ringbuf_reserve",
    132: "bpf_ringbuf_submit",
    133: "bpf_ringbuf_discard",
    158: "bpf_get_current_task_btf",
}

# Explicitly named enforcement/mutating helpers (include/uapi/linux/bpf.h; sure: verified).
BANNED_HELPERS: dict[int, str] = {
    36: "bpf_probe_write_user",
    58: "bpf_override_return",
    109: "bpf_send_signal",
    117: "bpf_send_signal_thread",
}

# Strict observe-only executable section prefix allowlist (libbpf program_types.rst; sure: verified).
# Anything outside this list — including lsm, ?lsm/*, fmod_ret/*, xdp, tc, cgroup/* — fails closed.
ALLOWED_EXEC_SECTION_PREFIXES: tuple[str, ...] = (
    "tracepoint/",
    "tp/",
    "tp_btf/",
    "raw_tp/",
    "raw_tracepoint/",
    "kprobe/",
    "kretprobe/",
    "fentry/",
    "fexit/",
    "iter/",
)


class ElfCheckError(ValueError):
    """Raised when an input file is not a supported ELF64 relocatable BPF object."""


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        raise ElfCheckError(f"string table offset {offset} out of bounds")
    end = blob.find(b"\x00", offset)
    if end == -1:
        raise ElfCheckError("unterminated string in section header string table")
    return blob[offset:end].decode("utf-8", errors="replace")


def check_bpf_object(path: Path) -> list[str]:
    """Return a list of policy violations for a single compiled BPF ELF64 object."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ElfCheckError(f"{path}: cannot read file: {exc}") from exc

    if len(data) < EHDR_SIZE or data[:4] != ELF_MAGIC:
        raise ElfCheckError(f"{path}: not a valid ELF file")
    if data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        raise ElfCheckError(f"{path}: expected little-endian ELF64")

    (
        _e_ident,
        e_type,
        e_machine,
        _e_version,
        _e_entry,
        _e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        _e_phentsize,
        _e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)

    if e_type != ET_REL:
        raise ElfCheckError(f"{path}: e_type={e_type}, expected ET_REL ({ET_REL})")
    if e_machine != EM_BPF:
        raise ElfCheckError(f"{path}: e_machine={e_machine}, expected EM_BPF ({EM_BPF})")
    if e_shnum == 0 or e_shnum >= SHN_LORESERVE or e_shstrndx >= SHN_LORESERVE:
        raise ElfCheckError(
            f"{path}: unsupported extended ELF section numbering (e_shnum={e_shnum}, e_shstrndx={e_shstrndx})"
        )
    if e_shentsize < SHDR_SIZE:
        raise ElfCheckError(f"{path}: invalid e_shentsize={e_shentsize}")
    sh_table_end = e_shoff + e_shentsize * e_shnum
    if e_shoff == 0 or sh_table_end > len(data):
        raise ElfCheckError(f"{path}: truncated section header table")
    if e_shstrndx >= e_shnum:
        raise ElfCheckError(f"{path}: invalid e_shstrndx={e_shstrndx}")

    sections: list[tuple[int, int, int, int, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, _sh_addr, sh_offset, sh_size, *_rest = struct.unpack_from(
            "<IIQQQQIIQQ", data, off
        )
        if sh_type != SHT_NOBITS and sh_offset + sh_size > len(data):
            raise ElfCheckError(f"{path}: section {i} extends past end of file")
        sections.append((sh_name, sh_type, sh_flags, sh_offset, sh_size))

    _, shstr_type, _, shstr_off, shstr_size = sections[e_shstrndx]
    if shstr_type != SHT_STRTAB:
        raise ElfCheckError(f"{path}: .shstrtab has sh_type={shstr_type}, expected SHT_STRTAB ({SHT_STRTAB})")
    shstrtab = data[shstr_off : shstr_off + shstr_size]

    violations: list[str] = []
    program_sections = 0
    for sh_name, sh_type, sh_flags, sh_offset, sh_size in sections:
        name = _read_cstr(shstrtab, sh_name)
        if not (sh_flags & SHF_EXECINSTR):
            continue
        if sh_type == SHT_NOBITS:
            raise ElfCheckError(f"{path}: executable section {name!r} has SHT_NOBITS")
        if sh_flags & SHF_COMPRESSED:
            raise ElfCheckError(f"{path}: compressed executable section {name!r} is unsupported")
        # clang emits a (usually empty) .text section for BPF subprograms; scan its instructions
        # for helper calls, but require at least one attachable observe-only program section.
        if name != ".text":
            program_sections += 1
            if not any(name.startswith(prefix) for prefix in ALLOWED_EXEC_SECTION_PREFIXES):
                violations.append(
                    f"{path}: disallowed executable section {name!r} (must use observe-only attach prefix)"
                )
        if sh_size % BPF_INSN_SIZE != 0:
            raise ElfCheckError(f"{path}: section {name!r} size {sh_size} not a multiple of 8")
        for insn_off in range(sh_offset, sh_offset + sh_size, BPF_INSN_SIZE):
            opcode, regs, _off, imm = struct.unpack_from("<BBhi", data, insn_off)
            src_reg = (regs >> 4) & 0xF
            # src_reg == 0: kernel helper call (src_reg == 1 is BPF-to-BPF subprog call,
            # src_reg == 2 is kfunc call).
            if opcode == BPF_JMP_CALL and src_reg == 0:
                if imm in BANNED_HELPERS:
                    violations.append(
                        f"{path}: section {name!r} calls banned helper "
                        f"{BANNED_HELPERS[imm]} (id={imm})"
                    )
                elif imm not in ALLOWED_HELPERS:
                    violations.append(
                        f"{path}: section {name!r} calls unlisted helper id={imm}"
                    )
            elif opcode == BPF_JMP_CALL and src_reg == 2:
                violations.append(
                    f"{path}: section {name!r} calls unreviewed kfunc (imm={imm})"
                )

    if program_sections == 0:
        raise ElfCheckError(f"{path}: BPF object contains no attachable program sections")
    return violations


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print("usage: check_bpf_helpers.py <object.bpf.o> [...]", file=sys.stderr)
        return 2

    all_violations: list[str] = []
    for raw in args:
        try:
            all_violations.extend(check_bpf_object(Path(raw)))
        except ElfCheckError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    if all_violations:
        for v in all_violations:
            print(f"DENIED: {v}", file=sys.stderr)
        return 1

    print(f"OK: checked {len(args)} BPF object(s), all helpers observe-only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
