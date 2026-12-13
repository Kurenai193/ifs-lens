"""Image-to-image diff and buildfile-to-image cross-reference.

Both operations return plain dicts so the CLI can render them as
human text or JSON from exactly the same data.

Exit-code convention (shared with ``check``):
  0 - no differences / buildfile and image agree
  1 - differences found (diff) or missing/extra entries (xref)
  2 - an input could not be parsed (handled by the CLI)
"""

from __future__ import annotations

import difflib
import hashlib
from collections import defaultdict

from . import script as scriptmod
from .buildfile import BuildFile
from .ifs import Entry, Image


def boot_sequence(image: Image) -> list[scriptmod.ScriptCommand]:
    """Decode the compiled .script of an image (empty list if none)."""
    entry = None
    if image.header.script_ino:
        entry = image.by_ino(image.header.script_ino)
    if entry is None:
        entry = image.by_path("proc/boot/.script")
    if entry is None or entry.kind != "file":
        return []
    return scriptmod.decode_script(image.file_bytes(entry))


def _entry_summary(image: Image, e: Entry) -> dict:
    summary = {
        "path": e.path,
        "kind": e.kind,
        "size": e.size if e.kind == "file" else len(e.sym_target or ""),
        "perms": f"{e.perms:04o}",
        "uid": e.uid,
        "gid": e.gid,
        "sym_target": e.sym_target,
    }
    if e.kind == "file":
        summary["sha256"] = hashlib.sha256(image.file_bytes(e)).hexdigest()
    return summary


def _group(entries: list[Entry]) -> dict[str, list[Entry]]:
    grouped: dict[str, list[Entry]] = defaultdict(list)
    for e in entries:
        grouped[e.path].append(e)
    return grouped


def _cksum_block(old_stored, old_computed, new_stored, new_computed):
    def side(stored, computed):
        if stored is None:
            return None
        return {"stored": stored, "computed": computed,
                "ok": stored == computed}
    return {
        "old": side(old_stored, old_computed),
        "new": side(new_stored, new_computed),
        "changed": (old_stored, old_computed) != (new_stored, new_computed),
    }


def diff_images(old: Image, new: Image,
                old_name: str = "old", new_name: str = "new") -> dict:
    """Compare two parsed IFS images entry by entry.

    Entries are matched by path; duplicate paths are paired in
    dirent order and unpaired instances count as added/removed.
    """
    old_by_path = _group(old.entries)
    new_by_path = _group(new.entries)

    added: list[dict] = []
    removed: list[dict] = []
    changed: list[dict] = []

    for path in sorted(set(old_by_path) | set(new_by_path)):
        olds = old_by_path.get(path, [])
        news = new_by_path.get(path, [])
        for e in olds[len(news):]:
            removed.append(_entry_summary(old, e))
        for e in news[len(olds):]:
            added.append(_entry_summary(new, e))
        for o, n in zip(olds, news):
            changes = []
            if o.kind != n.kind:
                changes.append("kind")
            if o.kind == "file" and n.kind == "file" and o.size != n.size:
                changes.append("resized")
            if o.perms != n.perms:
                changes.append("re-permissioned")
            if (o.uid, o.gid) != (n.uid, n.gid):
                changes.append("re-owned")
            if o.sym_target != n.sym_target:
                changes.append("symlink-target")
            if o.kind == "file" and n.kind == "file" and \
                    old.file_bytes(o) != new.file_bytes(n):
                changes.append("content")
            if changes:
                changed.append({
                    "path": path,
                    "changes": changes,
                    "old": _entry_summary(old, o),
                    "new": _entry_summary(new, n),
                })

    old_boot = [c.describe() for c in boot_sequence(old)]
    new_boot = [c.describe() for c in boot_sequence(new)]
    boot_diff = list(difflib.unified_diff(
        old_boot, new_boot, fromfile=f"{old_name} boot sequence",
        tofile=f"{new_name} boot sequence", lineterm=""))

    def header_fields(image: Image) -> dict:
        shdr = image.startup
        return {
            "machine": shdr.machine_name if shdr else None,
            "compression": shdr.compression_name if shdr else None,
            "mountpoint": image.header.mountpoint,
            "file_size": image.file_size,
            "image_size": image.header.image_size,
            "entries": len(image.entries),
        }

    old_hdr, new_hdr = header_fields(old), header_fields(new)
    # file_size / image_size / entry count are derived quantities:
    # report them, but they do not by themselves count as a
    # difference (a re-compressed copy of the same image differs in
    # compression and checksums, which do count).
    header_changed = [k for k in ("machine", "compression", "mountpoint")
                      if old_hdr[k] != new_hdr[k]]

    checksums = {
        "image": _cksum_block(old.stored_image_cksum,
                              old.computed_image_cksum,
                              new.stored_image_cksum,
                              new.computed_image_cksum),
        "startup": _cksum_block(old.stored_startup_cksum,
                                old.computed_startup_cksum,
                                new.stored_startup_cksum,
                                new.computed_startup_cksum),
    }

    def file_bytes(image: Image) -> int:
        return sum(e.size for e in image.entries if e.kind == "file")

    has_differences = bool(
        added or removed or changed or old_boot != new_boot
        or header_changed
        or checksums["image"]["changed"] or checksums["startup"]["changed"])

    return {
        "old": old_name,
        "new": new_name,
        "has_differences": has_differences,
        "added": added,
        "removed": removed,
        "changed": changed,
        "boot_sequence": {
            "changed": old_boot != new_boot,
            "old": old_boot,
            "new": new_boot,
            "diff": boot_diff,
        },
        "checksums": checksums,
        "header": {
            "old": old_hdr,
            "new": new_hdr,
            "changed_fields": header_changed,
        },
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "old_file_bytes": file_bytes(old),
            "new_file_bytes": file_bytes(new),
            "file_bytes_delta": file_bytes(new) - file_bytes(old),
        },
    }


def xref_buildfile(bf: BuildFile, image: Image,
                   buildfile_name: str = "buildfile",
                   image_name: str = "image") -> dict:
    """Compare the manifest a buildfile predicts against an image.

    Directory dirents are implicit in mkifs output (the buildfile
    does not list them), so they are reported separately and never
    count as extra. Everything else in the image that the buildfile
    does not predict is "extra"; everything predicted but absent is
    "missing" - the classic silent search-path miss.
    """
    predicted = bf.predicted_manifest()
    predicted_paths = [p["path"] for p in predicted]

    actual_entries = [e for e in image.entries if e.kind != "dir"]
    actual_paths = [e.path for e in actual_entries]
    directories = [e.path for e in image.entries if e.kind == "dir"]

    predicted_set = set(predicted_paths)
    actual_set = set(actual_paths)
    missing = [p for p in predicted if p["path"] not in actual_set]
    extra = [_entry_summary(image, e) for e in actual_entries
             if e.path not in predicted_set]
    matched = sorted(predicted_set & actual_set)

    def dupes(paths: list[str]) -> list[str]:
        seen, out = set(), []
        for p in paths:
            if p in seen and p not in out:
                out.append(p)
            seen.add(p)
        return out

    match = not missing and not extra
    return {
        "buildfile": buildfile_name,
        "image": image_name,
        "match": match,
        "predicted": predicted,
        "matched": matched,
        "missing": missing,
        "extra": extra,
        "predicted_duplicates": dupes(predicted_paths),
        "actual_duplicates": dupes(actual_paths),
        "implicit_directories": directories,
        "summary": {
            "predicted": len(predicted),
            "actual": len(actual_entries),
            "matched": len(matched),
            "missing": len(missing),
            "extra": len(extra),
        },
    }
