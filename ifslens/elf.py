"""Minimal ELF reader focused on what boot-image validation needs:
class, machine, type, PT_INTERP, and the DT_NEEDED / DT_SONAME sets.

It walks *program headers* (PT_DYNAMIC + PT_LOAD address mapping), not
section headers: mkifs strips section headers from non-boot files in
the image, so section-based analysis (readelf -d style) fails on real
images while program headers survive.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SONAME = 14

TYPE_NAMES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}


@dataclass
class ElfInfo:
    elf_class: int          # 1 = 32-bit, 2 = 64-bit
    big_endian: bool
    e_type: int
    machine: int
    needed: list[str] = field(default_factory=list)
    soname: str | None = None
    interp: str | None = None

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.e_type, f"ET_{self.e_type}")


def _cstring(buf: bytes, start: int) -> str:
    end = buf.find(b"\x00", start)
    if end == -1:
        end = len(buf)
    return buf[start:end].decode("utf-8", errors="replace")


def parse_elf(buf: bytes) -> ElfInfo | None:
    """Parse ELF program/dynamic headers. Returns None if not an ELF."""
    if len(buf) < 16 or buf[:4] != b"\x7fELF":
        return None
    elf_class = buf[4]
    big_endian = buf[5] == 2
    en = ">" if big_endian else "<"
    try:
        if elf_class == 2:
            e_type, e_machine = struct.unpack_from(en + "HH", buf, 16)
            (e_phoff,) = struct.unpack_from(en + "Q", buf, 32)
            e_phentsize, e_phnum = struct.unpack_from(en + "HH", buf, 54)
            phdr_fmt, dyn_fmt = en + "IIQQQQQQ", en + "qQ"
            phdr_size, dyn_size = 56, 16
        elif elf_class == 1:
            e_type, e_machine = struct.unpack_from(en + "HH", buf, 16)
            (e_phoff,) = struct.unpack_from(en + "I", buf, 28)
            e_phentsize, e_phnum = struct.unpack_from(en + "HH", buf, 42)
            phdr_fmt, dyn_fmt = en + "IIIIIIII", en + "iI"
            phdr_size, dyn_size = 32, 8
        else:
            return None
    except struct.error:
        return None

    info = ElfInfo(elf_class=elf_class, big_endian=big_endian,
                   e_type=e_type, machine=e_machine)
    if e_phoff == 0 or e_phnum == 0:
        return info
    entsize = e_phentsize or phdr_size

    loads = []      # (vaddr, offset, filesz)
    dynamic_off = None
    dynamic_filesz = 0
    for i in range(e_phnum):
        off = e_phoff + i * entsize
        if off + phdr_size > len(buf):
            break
        vals = struct.unpack_from(phdr_fmt, buf, off)
        if elf_class == 2:
            p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = vals[0], vals[1], vals[2], vals[3], vals[4], vals[5]
        else:
            p_type, p_offset, p_vaddr, _paddr, p_filesz = vals[0], vals[1], vals[2], vals[3], vals[4]
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC:
            dynamic_off, dynamic_filesz = p_offset, p_filesz
        elif p_type == PT_INTERP:
            info.interp = _cstring(buf, p_offset)

    if dynamic_off is None:
        return info

    def vaddr_to_offset(vaddr: int) -> int | None:
        for v, o, sz in loads:
            if v <= vaddr < v + sz:
                return o + (vaddr - v)
        return None

    strtab_vaddr = None
    needed_offsets = []
    soname_offset = None
    pos = dynamic_off
    dyn_end = dynamic_off + dynamic_filesz if dynamic_filesz else len(buf)
    while pos + dyn_size <= min(dyn_end, len(buf)):
        tag, val = struct.unpack_from(dyn_fmt, buf, pos)
        pos += dyn_size
        if tag == DT_NULL:
            break
        if tag == DT_STRTAB:
            strtab_vaddr = val
        elif tag == DT_NEEDED:
            needed_offsets.append(val)
        elif tag == DT_SONAME:
            soname_offset = val
    if strtab_vaddr is not None:
        strtab_off = vaddr_to_offset(strtab_vaddr)
        if strtab_off is not None:
            info.needed = [_cstring(buf, strtab_off + o) for o in needed_offsets]
            if soname_offset is not None:
                info.soname = _cstring(buf, strtab_off + soname_offset)
    return info
