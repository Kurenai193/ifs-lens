#!/usr/bin/env python3
"""Build spec-faithful QNX IFS fixture images for IFS Lens tests/demo.

The images are written byte-by-byte from the published format spec
(sys/image.h, sys/startup.h, mkifs writer behavior):

* 256-byte startup_header + dummy startup code + startup trailer
* imagefs header + dirent chain + file data + image trailer
* trailer checksums computed with the mkifs writer algorithm
  (32-bit word-sum in target endianness over the uncompressed stream)
* .script stored as *compiled* script_cmd records, like real mkifs
  output (produced here by a mini script compiler)
* executables are real ELF64 files with PT_DYNAMIC segments, the way
  mkifs-stripped binaries look (no section headers)

Fixtures:
  good.ifs       - a complete, bootable x86_64 image
  broken.ifs     - same image with libc.so.6 removed (DT_NEEDED and
                   symlink findings, verdict NOT BOOTABLE)
  good-zlib.ifs  - the good image with a zlib-compressed imagefs
"""

from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ifslens.ifs import qnx_cksum  # noqa: E402

EM_X86_64 = 62
INO_BOOTSTRAP_EXE = 0x20000000


# --------------------------------------------------------------------
# minimal ELF64 builder (program headers only, like mkifs output)

def make_elf(*, e_type=2, machine=EM_X86_64, needed=(), soname=None,
             interp=None) -> bytes:
    dynstr = bytearray(b"\x00")
    soname_off = None
    if soname:
        soname_off = len(dynstr)
        dynstr += soname.encode() + b"\x00"
    needed_offs = []
    for name in needed:
        needed_offs.append(len(dynstr))
        dynstr += name.encode() + b"\x00"

    phnum = 3 if interp else 2
    phoff = 64
    interp_bytes = (interp.encode() + b"\x00") if interp else b""
    interp_off = phoff + 56 * phnum
    dynstr_off = interp_off + len(interp_bytes)
    dyn_off = dynstr_off + len(dynstr)

    dyn = bytearray()
    dyn += struct.pack("<qQ", 5, dynstr_off)                    # DT_STRTAB
    for off in needed_offs:
        dyn += struct.pack("<qQ", 1, off)                       # DT_NEEDED
    if soname_off is not None:
        dyn += struct.pack("<qQ", 14, soname_off)               # DT_SONAME
    dyn += struct.pack("<qQ", 0, 0)                             # DT_NULL

    total = dyn_off + len(dyn)
    out = bytearray()
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    out += struct.pack("<16sHHIQQQIHHHHHH", e_ident, e_type, machine, 1,
                       0, phoff, 0, 0, 64, 56, phnum, 0, 0, 0)
    out += struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    out += struct.pack("<IIQQQQQQ", 2, 4, dyn_off, dyn_off, dyn_off,
                       len(dyn), len(dyn), 8)
    if interp:
        out += struct.pack("<IIQQQQQQ", 3, 4, interp_off, interp_off,
                           interp_off, len(interp_bytes),
                           len(interp_bytes), 1)
    out += interp_bytes
    out += dynstr
    out += dyn
    return bytes(out)


# --------------------------------------------------------------------
# mini compiler for the binary .script format (sys/image.h script_cmd)

def compile_script_exact(commands: list[dict]) -> bytes:
    """Compile with record sizes exact (no inter-record padding),
    matching how mkifs packs script_cmd records."""
    out = bytearray()
    for cmd in commands:
        kind = cmd["type"]
        if kind == "external":
            argv = cmd.get("argv", [])
            env = cmd.get("env", [])
            strings = [cmd["cmd"]] + argv + env
            blob = b"".join(s.encode() + b"\x00" for s in strings)
            body = struct.pack("<BBBBBBBB", 0, cmd.get("flags", 0), 0, 0,
                               cmd.get("policy", 0), cmd.get("priority", 0),
                               len(argv), len(env)) + blob
            typ = 0
        elif kind in ("waitfor", "reopen"):
            checks = cmd.get("checks", 0)
            body = struct.pack("<BB", checks & 0xFF, (checks >> 8) & 0xFF) \
                + cmd["target"].encode() + b"\x00"
            typ = 1 if kind == "waitfor" else 2
        elif kind == "display_msg":
            body = cmd["msg"].encode() + b"\x00"
            typ = 3
        elif kind == "procmgr_symlink":
            body = cmd["src"].encode() + b"\x00" \
                + cmd["dest"].encode() + b"\x00"
            typ = 4
        else:
            raise ValueError(kind)
        size = 4 + len(body)
        out += struct.pack("<BBBB", size & 0xFF, (size >> 8) & 0xFF,
                           typ, 0) + body
    return bytes(out)


# --------------------------------------------------------------------
# IFS assembly

def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_imagefs(files: list[dict], *, endian="<") -> bytes:
    """files: dicts with path/kind/mode and kind-specific fields.
    Inos are assigned in order; the procnto entry gets the
    BOOTSTRAP_EXE ino bit and boot_ino[0]."""
    # root dirent first
    entries = [dict(path="", kind="dir", mode=0o040755)] + files
    ino = 1
    boot_ino = [0, 0, 0, 0]
    script_ino = 0
    for e in entries:
        e["ino"] = ino
        ino += 1
        if e["path"].endswith("procnto-smp-instr"):
            e["ino"] |= INO_BOOTSTRAP_EXE
            boot_ino[0] = e["ino"]
        if e["path"] == "proc/boot/.script":
            script_ino = e["ino"]

    mount = b"/\x00"
    dir_offset = _align(88 + len(mount), 4)

    dirents = bytearray()
    for e in entries:
        mode = e["mode"]
        ftype = mode & 0o170000
        if ftype == 0o100000:
            body = struct.pack(endian + "II", 0, len(e["data"])) \
                + e["path"].encode() + b"\x00"
        elif ftype == 0o120000:
            target = e["target"].encode()
            path_b = e["path"].encode()
            body = struct.pack(endian + "HH", len(path_b) + 1, len(target)) \
                + path_b + b"\x00" + target + b"\x00"
        elif ftype in (0o020000, 0o060000, 0o010000):
            body = struct.pack(endian + "II", e.get("dev", 0),
                               e.get("rdev", 0)) \
                + e["path"].encode() + b"\x00"
        else:
            body = e["path"].encode() + b"\x00"
        size = _align(24 + len(body), 4)
        attr = struct.pack(endian + "HHIIIII", size, 0, e["ino"], mode,
                           e.get("gid", 0), e.get("uid", 0),
                           e.get("mtime", 0))
        dirent = (attr + body).ljust(size, b"\x00")
        e["dirent_index"] = len(dirents)
        dirents += dirent
        e["dirent"] = dirent

    hdr_dir_size = dir_offset + len(dirents)

    # file data area: each file at a 16-byte aligned offset
    data_area = bytearray()
    for e in entries:
        if e["kind"] == "file":
            off = _align(hdr_dir_size + len(data_area), 16)
            data_area += b"\x00" * (off - hdr_dir_size - len(data_area))
            e["offset"] = off
            data_area += e["data"]

    image_size = hdr_dir_size + len(data_area) + 4

    # patch file offsets into dirents
    dirents = bytearray()
    for e in entries:
        d = bytearray(e["dirent"])
        if e["kind"] == "file":
            struct.pack_into(endian + "I", d, 24, e["offset"])
        dirents += d

    header = struct.pack(
        endian + "7sBIII" + "I" * 4 + "II" + "I" * 10 + "I",
        b"imagefs", 0, image_size, hdr_dir_size, dir_offset,
        *boot_ino, script_ino, 0,
        *([0] * 10), 0)
    assert len(header) == 88, len(header)
    fs = bytearray()
    fs += header
    fs += mount
    fs += b"\x00" * (dir_offset - len(fs))
    fs += dirents
    fs += data_area
    cksum = qnx_cksum(bytes(fs), endian)
    fs += struct.pack(endian + "I", cksum)
    assert len(fs) == image_size, (len(fs), image_size)
    return bytes(fs)


def build_ifs(files: list[dict], *, machine=EM_X86_64,
              compression="none") -> bytes:
    fs = build_imagefs(files)
    comp_code = {"none": 0, "zlib": 1}[compression]
    flags1 = 0x01 | (comp_code << 2)     # VIRTUAL | compression
    startup_code = bytes((i * 7 + 3) & 0xFF for i in range(512))
    startup_size = 256 + len(startup_code) + 4
    payload = fs if compression == "none" else zlib.compress(fs, 9)
    stored_size = startup_size + len(payload)
    header = struct.pack(
        "<IHBBHH" + "I" * 9 + "H",
        0x00FF7EEB, 1, flags1, 0, 256, machine,
        0x80100000, 0, 0, 0x100000, 0x08000000,
        startup_size, stored_size, 0, len(fs), 0)
    header = header.ljust(256, b"\x00")
    startup_body = header + startup_code
    trailer = struct.pack("<I", qnx_cksum(startup_body, "<"))
    return startup_body + trailer + payload


# --------------------------------------------------------------------
# fixture definitions

LD = "/proc/boot/ldqnx-64.so.2"

SCRIPT_COMMANDS = [
    {"type": "display_msg", "msg": "IFS Lens fixture image"},
    {"type": "external", "cmd": "/proc/boot/devc-ser8250",
     "argv": ["devc-ser8250"], "env": ["PATH=/proc/boot"],
     "flags": 0x24, "policy": 1, "priority": 10},
    {"type": "waitfor", "target": "/dev/ser1", "checks": 50},
    {"type": "external", "cmd": "/proc/boot/esh", "argv": ["esh"],
     "env": ["PATH=/proc/boot", "LD_LIBRARY_PATH=/proc/boot"],
     "flags": 0x02},
]


def fixture_files(*, with_libc=True) -> list[dict]:
    files = [
        dict(path="proc", kind="dir", mode=0o040755),
        dict(path="proc/boot", kind="dir", mode=0o040755),
        dict(path="lib", kind="dir", mode=0o040755),
        dict(path="usr", kind="dir", mode=0o040755),
        dict(path="usr/lib", kind="dir", mode=0o040755),
        dict(path="dev", kind="dir", mode=0o040755),
        dict(path="etc", kind="dir", mode=0o040755),
        dict(path="proc/boot/procnto-smp-instr", kind="file",
             mode=0o100755, data=make_elf(e_type=2)),
        dict(path="proc/boot/ldqnx-64.so.2", kind="file", mode=0o100755,
             data=make_elf(e_type=3, soname="ldqnx-64.so.2")),
    ]
    if with_libc:
        files.append(dict(
            path="proc/boot/libc.so.6", kind="file", mode=0o100644,
            data=make_elf(e_type=3, soname="libc.so.6")))
    files += [
        dict(path="proc/boot/libc.so", kind="symlink", mode=0o120777,
             target="libc.so.6"),
        dict(path="proc/boot/devc-ser8250", kind="file", mode=0o100755,
             data=make_elf(e_type=2, needed=["libc.so.6"], interp=LD)),
        dict(path="proc/boot/esh", kind="file", mode=0o100755,
             data=make_elf(e_type=2, needed=["libc.so.6"], interp=LD)),
        dict(path="proc/boot/.script", kind="file", mode=0o100644,
             data=compile_script_exact(SCRIPT_COMMANDS)),
        dict(path="dev/ser1", kind="device", mode=0o020666,
             dev=1, rdev=0x1000001),
        dict(path="dev/console", kind="symlink", mode=0o120777,
             target="/dev/ser1"),
        dict(path="usr/lib/ldqnx-64.so.2", kind="symlink", mode=0o120777,
             target="/proc/boot/ldqnx-64.so.2"),
        dict(path="etc/syslog.conf", kind="file", mode=0o100644,
             data=b"# fixture syslog.conf\n*.* /dev/console\n"),
    ]
    return files


def main(outdir: str) -> None:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    good = build_ifs(fixture_files(with_libc=True))
    broken = build_ifs(fixture_files(with_libc=False))
    good_zlib = build_ifs(fixture_files(with_libc=True),
                          compression="zlib")
    for name, blob in [("good.ifs", good), ("broken.ifs", broken),
                       ("good-zlib.ifs", good_zlib)]:
        (out / name).write_bytes(blob)
        print(f"{name}: {len(blob)} bytes")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures")
