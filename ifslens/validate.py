"""Bootability rule engine for QNX IFS images.

Each finding carries a stable rule ID so results are diffable and
CI-friendly. Severities: error (image will not boot / is corrupt),
warning (likely problem), info. The verdict is BOOTABLE when there
are no errors.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass

from . import elf as elfmod
from . import script as scriptmod
from .ifs import Image, S_IFREG


@dataclass
class Finding:
    rule: str
    severity: str   # "error" | "warning" | "info"
    subject: str
    message: str


def _resolve(image: Image, target: str, base_dir: str = "") -> str | None:
    """Resolve a path against the image namespace. Absolute targets
    are rooted at the image root; relative ones at ``base_dir``.
    Returns the normalized in-image path or None if it escapes."""
    if target.startswith("/"):
        cand = target.strip("/")
    else:
        cand = posixpath.join(base_dir, target) if base_dir else target
    norm = posixpath.normpath(cand)
    if norm.startswith(".."):
        return None
    return norm


def validate(image: Image) -> list[Finding]:
    out: list[Finding] = []
    hdr = image.header
    shdr = image.startup

    # ---- STRUCT ----------------------------------------------------
    if shdr is not None and shdr.stored_size != image.file_size:
        out.append(Finding(
            "STRUCT-1", "error", "startup_header",
            f"stored_size is {shdr.stored_size} but the file is "
            f"{image.file_size} bytes (truncated or padded image)"))
    if hdr.image_size > len(image.fs):
        out.append(Finding(
            "STRUCT-2", "error", "image_header",
            f"image_size {hdr.image_size} exceeds imagefs data "
            f"{len(image.fs)}"))

    # ---- CKSUM -----------------------------------------------------
    if image.computed_image_cksum != image.stored_image_cksum:
        out.append(Finding(
            "CKSUM-1", "error", "image_trailer",
            f"image checksum mismatch: stored {image.stored_image_cksum:#010x}, "
            f"computed {image.computed_image_cksum:#010x}"))
    if shdr is not None and image.computed_startup_cksum is not None:
        if image.computed_startup_cksum != image.stored_startup_cksum:
            out.append(Finding(
                "CKSUM-2", "error", "startup_trailer",
                f"startup checksum mismatch: stored "
                f"{image.stored_startup_cksum:#010x}, computed "
                f"{image.computed_startup_cksum:#010x}"))

    # ---- BOOT ------------------------------------------------------
    if hdr.script_ino and image.by_ino(hdr.script_ino) is None:
        out.append(Finding(
            "BOOT-1", "error", "image_header",
            f"script_ino {hdr.script_ino} does not match any dirent"))
    for ino in hdr.boot_ino:
        if ino and image.by_ino(ino) is None:
            out.append(Finding(
                "BOOT-1", "error", "image_header",
                f"boot_ino {ino:#x} does not match any dirent"))
    has_bootstrap = any(e.is_bootstrap for e in image.entries)
    procnto = [e for e in image.entries
               if e.basename.startswith("procnto") and e.kind == "file"]
    if not has_bootstrap and not procnto:
        out.append(Finding(
            "BOOT-2", "error", "/proc/boot",
            "no bootstrap executable and no procnto kernel in the image"))

    # ---- SCRIPT ----------------------------------------------------
    script_entry = image.by_ino(hdr.script_ino) if hdr.script_ino else None
    if script_entry is None:
        script_entry = image.by_path("proc/boot/.script")
    commands: list[scriptmod.ScriptCommand] = []
    if script_entry is not None and script_entry.kind == "file":
        commands = scriptmod.decode_script(image.file_bytes(script_entry))
        for cmd in commands:
            if cmd.type == 0 and cmd.command:
                resolved = _resolve(image, cmd.command)
                found = resolved and image.by_path(resolved)
                if not found:
                    # procnto runs script commands with PATH=/proc/boot
                    alt = image.by_path("proc/boot/" + cmd.command.rsplit("/", 1)[-1])
                    found = alt
                if not found:
                    out.append(Finding(
                        "SCRIPT-1", "error", cmd.command,
                        "boot script runs this command but it is not "
                        "in the image"))
            elif cmd.type in (1, 2) and cmd.target.startswith("/"):
                resolved = _resolve(image, cmd.target)
                if resolved and image.by_path(resolved) is None \
                        and not resolved.startswith("dev/"):
                    out.append(Finding(
                        "SCRIPT-2", "warning", cmd.target,
                        "waitfor/reopen target is not in the image "
                        "(may be created by a driver at runtime)"))

    # ---- LINK ------------------------------------------------------
    for e in image.entries:
        if e.kind == "symlink" and e.sym_target:
            base = e.path.rsplit("/", 1)[0] if "/" in e.path else ""
            resolved = _resolve(image, e.sym_target, base)
            if resolved is None or image.by_path(resolved) is None:
                out.append(Finding(
                    "LINK-1", "error", e.path,
                    f"symlink target '{e.sym_target}' does not resolve "
                    f"inside the image"))

    # ---- ELF -------------------------------------------------------
    provided: set[str] = set()
    elf_infos: dict[str, elfmod.ElfInfo] = {}
    for e in image.entries:
        if e.kind == "file":
            provided.add(e.basename)
            info = elfmod.parse_elf(image.file_bytes(e))
            if info is not None:
                elf_infos[e.path] = info
                if info.soname:
                    provided.add(info.soname)
    for path, info in elf_infos.items():
        if shdr is not None and info.machine != shdr.machine:
            out.append(Finding(
                "ELF-1", "error", path,
                f"ELF machine {info.machine} does not match startup "
                f"header machine {shdr.machine} ({shdr.machine_name})"))
        for needed in info.needed:
            if needed not in provided:
                out.append(Finding(
                    "ELF-2", "error", path,
                    f"DT_NEEDED '{needed}' is not provided by any "
                    f"file in the image"))
        if info.interp:
            resolved = _resolve(image, info.interp)
            if resolved and image.by_path(resolved) is None:
                out.append(Finding(
                    "ELF-3", "warning", path,
                    f"PT_INTERP '{info.interp}' is not in the image"))

    # ---- HYGIENE ---------------------------------------------------
    seen: dict[str, int] = {}
    for e in image.entries:
        seen[e.path] = seen.get(e.path, 0) + 1
    for path, n in seen.items():
        if n > 1:
            out.append(Finding(
                "HYG-1", "error", path,
                f"path appears {n} times in the image"))
    for e in image.entries:
        if e.kind == "file" and e.perms & 0o002:
            out.append(Finding(
                "HYG-2", "warning", e.path,
                f"world-writable file (mode {e.perms:04o}) in a boot image"))
        if e.kind == "file" and e.perms & 0o6000:
            out.append(Finding(
                "HYG-3", "info", e.path,
                f"setuid/setgid bits set (mode {e.perms:04o})"))

    return out


def verdict(findings: list[Finding]) -> str:
    return "NOT BOOTABLE" if any(f.severity == "error" for f in findings) \
        else "BOOTABLE"
