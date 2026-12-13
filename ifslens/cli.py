"""IFS Lens command line interface.

Commands:
  inspect  - full report on an IFS image
  check    - bootability validation (CI gate; exit 0/1/2)
  build    - analyze an mkifs buildfile
  diff     - compare two IFS images (exit 0 same / 1 differ / 2 bad)
  xref     - buildfile-predicted manifest vs actual image contents
             (exit 0 agree / 1 missing or extra / 2 bad input)
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from . import buildfile as buildfile_mod
from . import compare as compare_mod
from . import validate as validate_mod
from .ifs import (CompressedPayload, IfsError, Image, parse_image)


def _fmt_size(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MiB"
    if n >= 1024:
        return f"{n / 1024:.1f} KiB"
    return f"{n} B"


def _load(path: str) -> Image:
    with open(path, "rb") as fh:
        return parse_image(fh.read())


def _image_summary(image: Image) -> dict:
    shdr = image.startup
    counts = Counter(e.kind for e in image.entries)
    total_file_bytes = sum(e.size for e in image.entries if e.kind == "file")
    summary = {
        "file_size": image.file_size,
        "mountpoint": image.header.mountpoint,
        "entries": len(image.entries),
        "kinds": dict(counts),
        "file_bytes": total_file_bytes,
        "image_cksum": {
            "stored": image.stored_image_cksum,
            "computed": image.computed_image_cksum,
            "ok": image.stored_image_cksum == image.computed_image_cksum,
        },
    }
    if shdr is not None:
        summary["startup"] = {
            "machine": shdr.machine_name,
            "compression": shdr.compression_name,
            "virtual": shdr.virtual,
            "startup_size": shdr.startup_size,
            "stored_size": shdr.stored_size,
            "imagefs_size": shdr.imagefs_size,
            "ram_paddr": shdr.ram_paddr,
            "ram_size": shdr.ram_size,
        }
        summary["startup_cksum"] = {
            "stored": image.stored_startup_cksum,
            "computed": image.computed_startup_cksum,
            "ok": image.stored_startup_cksum == image.computed_startup_cksum,
        }
    return summary


_boot_sequence = compare_mod.boot_sequence


def cmd_inspect(args) -> int:
    try:
        image = _load(args.image)
    except CompressedPayload as exc:
        shdr = exc.startup
        print(f"{args.image}: {exc}")
        print(f"  startup header: {shdr.machine_name}, "
              f"{shdr.compression_name}-compressed, "
              f"stored {_fmt_size(shdr.stored_size)}, "
              f"imagefs {_fmt_size(shdr.imagefs_size)} uncompressed")
        return 2
    except (IfsError, OSError) as exc:
        print(f"ifslens: {exc}", file=sys.stderr)
        return 2

    if args.json:
        data = _image_summary(image)
        data["entries"] = [
            {"path": e.path, "kind": e.kind, "size": e.size,
             "mode": oct(e.perms), "ino": e.ino,
             "sym_target": e.sym_target}
            for e in image.entries]
        data["boot_sequence"] = [c.describe() for c in _boot_sequence(image)]
        print(json.dumps(data, indent=2))
        return 0

    shdr = image.startup
    print(f"IFS Lens - {args.image}")
    if shdr is not None:
        print(f"  Startup:  {shdr.machine_name}, "
              f"{'virtual' if shdr.virtual else 'physical'}, "
              f"{shdr.compression_name} imagefs, "
              f"startup {_fmt_size(shdr.startup_size)}, "
              f"image {_fmt_size(shdr.stored_size)} "
              f"(RAM {_fmt_size(shdr.ram_size)} @ {shdr.ram_paddr:#x})")
    else:
        print("  Startup:  none (bare imagefs)")
    print(f"  Mountpoint: {image.header.mountpoint}   "
          f"imagefs {_fmt_size(image.header.image_size)}")
    print()
    print(f"  {'Offset':>8} {'Size':>8}  Name")
    for e in image.entries:
        shown = e.path if e.path else "(root)"
        if e.kind == "file":
            print(f"  {e.offset:8x} {e.size:8x}  {shown}")
        elif e.kind == "symlink":
            print(f"  {'----':>8} {len(e.sym_target or ''):8x}  "
                  f"{shown} -> {e.sym_target}")
        else:
            print(f"  {'----':>8} {'----':>8}  {shown}")
    print()
    seq = _boot_sequence(image)
    if seq:
        print("  Boot sequence (decoded from the compiled .script):")
        for cmd in seq:
            print(f"    {cmd.describe()}")
        print()
    ck = "OK" if image.stored_image_cksum == image.computed_image_cksum else "MISMATCH"
    print(f"  Checksums: image={image.stored_image_cksum:#010x} ({ck})", end="")
    if image.stored_startup_cksum is not None:
        ck2 = "OK" if image.stored_startup_cksum == image.computed_startup_cksum \
            else "MISMATCH"
        print(f" startup={image.stored_startup_cksum:#010x} ({ck2})", end="")
    print()
    return 0


def cmd_check(args) -> int:
    try:
        image = _load(args.image)
    except (IfsError, OSError) as exc:
        print(f"ifslens: {exc}", file=sys.stderr)
        return 2
    findings = validate_mod.validate(image)
    result = validate_mod.verdict(findings)
    if args.json:
        print(json.dumps({
            "image": args.image,
            "verdict": result,
            "findings": [
                {"rule": f.rule, "severity": f.severity,
                 "subject": f.subject, "message": f.message}
                for f in findings],
        }, indent=2))
    else:
        errors = sum(1 for f in findings if f.severity == "error")
        warnings = sum(1 for f in findings if f.severity == "warning")
        infos = sum(1 for f in findings if f.severity == "info")
        print(f"{args.image}: {len(findings)} findings "
              f"({errors} errors, {warnings} warnings, {infos} info)")
        for f in findings:
            mark = {"error": "ERROR", "warning": "WARN ", "info": "INFO "}[f.severity]
            print(f"  [{mark}] {f.rule} {f.subject}: {f.message}")
        print(f"Verdict: {result}")
    return 1 if result == "NOT BOOTABLE" else 0


def cmd_build(args) -> int:
    try:
        with open(args.buildfile, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print(f"ifslens: {exc}", file=sys.stderr)
        return 2
    bf = buildfile_mod.parse_buildfile(text)
    if args.json:
        print(json.dumps({
            "entries": [
                {"image_path": e.image_path,
                 "resolved_path": e.resolved_path,
                 "host_path": e.host_path,
                 "attrs": e.attrs, "inline": e.inline is not None}
                for e in bf.entries],
            "predicted_manifest": bf.predicted_manifest(),
            "variables": sorted(bf.variables),
            "duplicates": bf.duplicates(),
            "script_commands": bf.script_commands(),
        }, indent=2))
        return 0
    print(f"{args.buildfile}: {len(bf.entries)} entries")
    boot = bf.bootstrap
    if boot is not None:
        print("  Bootstrap block:")
        for line in (boot.inline or []):
            if line.strip():
                print(f"    {line.strip()}")
    for e in bf.entries:
        if e.is_bootstrap:
            continue
        src = "<inline>" if e.inline is not None else (e.host_path or "?")
        attrs = f"  [{ ' '.join(e.attrs) }]" if e.attrs else ""
        print(f"  {e.resolved_path} = {src}{attrs}")
    cmds = bf.script_commands()
    if cmds:
        print("  Boot script commands: " + ", ".join(cmds))
    if bf.variables:
        print("  Variables referenced: " +
              ", ".join("${" + v + "}" for v in sorted(bf.variables)))
    for dup in bf.duplicates():
        print(f"  WARNING duplicate image path: {dup}")
    return 0


def cmd_diff(args) -> int:
    try:
        old = _load(args.old)
        new = _load(args.new)
    except (IfsError, OSError) as exc:
        print(f"ifslens: {exc}", file=sys.stderr)
        return 2
    result = compare_mod.diff_images(old, new, args.old, args.new)
    if args.json:
        print(json.dumps(result, indent=2))
        return 1 if result["has_differences"] else 0
    s = result["summary"]
    print(f"diff {args.old} -> {args.new}: "
          f"{s['added']} added, {s['removed']} removed, "
          f"{s['changed']} changed "
          f"(file bytes {s['old_file_bytes']} -> {s['new_file_bytes']}, "
          f"{s['file_bytes_delta']:+d})")
    for e in result["added"]:
        print(f"  + {e['path']} ({e['kind']}, {e['size']} B, "
              f"mode {e['perms']})")
    for e in result["removed"]:
        print(f"  - {e['path']} ({e['kind']}, {e['size']} B, "
              f"mode {e['perms']})")
    for c in result["changed"]:
        detail = []
        if "resized" in c["changes"]:
            detail.append(f"size {c['old']['size']} -> {c['new']['size']} B")
        if "re-permissioned" in c["changes"]:
            detail.append(
                f"mode {c['old']['perms']} -> {c['new']['perms']}")
        if "kind" in c["changes"]:
            detail.append(f"kind {c['old']['kind']} -> {c['new']['kind']}")
        if "symlink-target" in c["changes"]:
            detail.append(f"target {c['old']['sym_target']} -> "
                          f"{c['new']['sym_target']}")
        if "re-owned" in c["changes"]:
            detail.append(f"owner {c['old']['uid']}:{c['old']['gid']} -> "
                          f"{c['new']['uid']}:{c['new']['gid']}")
        if "content" in c["changes"] and "resized" not in c["changes"]:
            detail.append("content changed (same size)")
        print(f"  ~ {c['path']}: {', '.join(detail)}")
    if result["boot_sequence"]["changed"]:
        print("  Boot sequence changed:")
        for line in result["boot_sequence"]["diff"]:
            print(f"    {line}")
    for name in ("image", "startup"):
        ck = result["checksums"][name]
        if ck["changed"]:
            def fmt(side):
                return "none" if side is None else f"{side['stored']:#010x}"
            print(f"  Checksum ({name}): {fmt(ck['old'])} -> "
                  f"{fmt(ck['new'])}")
    for field in result["header"]["changed_fields"]:
        print(f"  Header {field}: {result['header']['old'][field]} -> "
              f"{result['header']['new'][field]}")
    print("Verdict: " + ("DIFFERENT" if result["has_differences"]
                         else "IDENTICAL (no differences)"))
    return 1 if result["has_differences"] else 0


def cmd_xref(args) -> int:
    try:
        with open(args.buildfile, "r", encoding="utf-8") as fh:
            bf = buildfile_mod.parse_buildfile(fh.read())
        image = _load(args.image)
    except (IfsError, OSError) as exc:
        print(f"ifslens: {exc}", file=sys.stderr)
        return 2
    result = compare_mod.xref_buildfile(bf, image, args.buildfile, args.image)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0 if result["match"] else 1
    s = result["summary"]
    print(f"xref {args.buildfile} vs {args.image}: "
          f"{s['matched']}/{s['predicted']} predicted entries present, "
          f"{s['missing']} missing, {s['extra']} extra")
    for p in result["missing"]:
        src = "<inline>" if p["inline"] else (p["host_path"] or "?")
        print(f"  MISSING {p['path']} (buildfile source: {src})")
    for e in result["extra"]:
        print(f"  EXTRA   {e['path']} ({e['kind']}, {e['size']} B) - "
              f"in the image but not predicted by the buildfile")
    for path in result["predicted_duplicates"]:
        print(f"  WARNING buildfile predicts {path} more than once")
    for path in result["actual_duplicates"]:
        print(f"  WARNING image contains {path} more than once")
    print("Verdict: " + ("MATCH" if result["match"] else "MISMATCH"))
    return 0 if result["match"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ifslens",
        description="Inspect, validate and diff QNX IFS boot images "
                    "and mkifs buildfiles.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="full report on an IFS image")
    p_inspect.add_argument("image")
    p_inspect.add_argument("--json", action="store_true")
    p_inspect.set_defaults(func=cmd_inspect)

    p_check = sub.add_parser("check", help="bootability validation (CI gate)")
    p_check.add_argument("image")
    p_check.add_argument("--json", action="store_true")
    p_check.set_defaults(func=cmd_check)

    p_build = sub.add_parser("build", help="analyze an mkifs buildfile")
    p_build.add_argument("buildfile")
    p_build.add_argument("--json", action="store_true")
    p_build.set_defaults(func=cmd_build)

    p_diff = sub.add_parser(
        "diff", help="compare two IFS images",
        description="Compare two IFS images: added / removed / resized / "
                    "re-permissioned entries, boot-sequence changes and "
                    "checksum changes.",
        epilog="Exit codes: 0 = no differences, 1 = differences found, "
               "2 = an image could not be parsed.")
    p_diff.add_argument("old")
    p_diff.add_argument("new")
    p_diff.add_argument("--json", action="store_true")
    p_diff.set_defaults(func=cmd_diff)

    p_xref = sub.add_parser(
        "xref", help="buildfile-predicted manifest vs actual image",
        description="Cross-check an mkifs buildfile against a built IFS "
                    "image: entries the buildfile predicts but the image "
                    "lacks (missing), and entries in the image the "
                    "buildfile does not predict (extra).",
        epilog="Exit codes: 0 = buildfile and image agree, "
               "1 = missing and/or extra entries, "
               "2 = an input could not be parsed.")
    p_xref.add_argument("buildfile")
    p_xref.add_argument("image")
    p_xref.add_argument("--json", action="store_true")
    p_xref.set_defaults(func=cmd_xref)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
