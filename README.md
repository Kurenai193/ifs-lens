# IFS Lens

**Will it boot?** IFS Lens is a host-side tool for QNX 8.0 developers
that inspects, validates and diffs QNX IFS boot images and
`mkifs` buildfiles — on any Linux/macOS/Windows host, with **zero
dependencies** beyond Python 3, and **no QNX SDP install**.

`dumpifs` (inside the SDP) tells you what is in an image. IFS Lens
tells you whether the image will boot, and proves it in CI:

```console
$ ifslens check qemu-image.ifs
qemu-image.ifs: 3 findings (3 errors, 0 warnings, 0 info)
  [ERROR] LINK-1 proc/boot/libc.so: symlink target 'libc.so.6' does not resolve inside the image
  [ERROR] ELF-2 proc/boot/devc-ser8250: DT_NEEDED 'libc.so.6' is not provided by any file in the image
  [ERROR] ELF-2 proc/boot/esh: DT_NEEDED 'libc.so.6' is not provided by any file in the image
Verdict: NOT BOOTABLE
```

## What it does

- **Full format parsing** — the 256-byte `startup_header`, the
  `imagefs` header and dirent chain, trailer checksums recomputed
  with the exact `mkifs` writer algorithm (32-bit word-sum in target
  endianness over the uncompressed stream). Compression: none and
  zlib decoded today; LZO1X / UCL NRV2B chunk streams are framed and
  reported (pure-Python decoders in progress).
- **Boot-sequence reconstruction** — the `.script` in an IFS is a
  *compiled* binary (`script_cmd` records), not text. IFS Lens decodes
  it back into the boot sequence: commands, argv, environment,
  priorities, scheduling policies, `waitfor` gates.
- **Semantic validation** — a rule engine (STRUCT / CKSUM / BOOT /
  SCRIPT / LINK / ELF / HYGIENE) cross-references the image against
  itself: every command the boot script runs must exist; every symlink
  must resolve; every ELF's `DT_NEEDED` closure must be satisfiable
  from the image. ELF analysis walks *program headers*, so it works
  on `mkifs`-stripped binaries whose section headers are gone.
- **Buildfile analysis** — parse `mkifs` `.build` files (attribute
  blocks, `[prefix=...]` resolution, `.bootstrap`, inline files, the
  script block) into a predicted manifest, with duplicate-path and
  variable checks. The full rule catalog is in
  [`docs/RULES.md`](docs/RULES.md).
- **Buildfile ↔ image cross-check (`xref`)** — compare the manifest a
  buildfile predicts against what is actually in the built image:
  entries predicted but missing (the silent search-path miss) and
  entries present but not predicted.
- **Release diff (`diff`)** — added / removed / resized /
  re-permissioned / retargeted entries, content changes, boot-sequence
  changes and checksum changes between two images.

```console
$ python3 -m ifslens diff tests/fixtures/good.ifs tests/fixtures/broken.ifs
diff tests/fixtures/good.ifs -> tests/fixtures/broken.ifs: 0 added, 1 removed, 0 changed (file bytes 1536 -> 1301, -235)
  - proc/boot/libc.so.6 (file, 235 B, mode 0644)
  Checksum (image): 0x63c0308e -> 0xd76fdf9c
  Checksum (startup): 0xc91eda2a -> 0xc91ed7ca
Verdict: DIFFERENT

$ python3 -m ifslens xref examples/x86_64-generic.build tests/fixtures/broken.ifs
xref examples/x86_64-generic.build vs tests/fixtures/broken.ifs: 9/10 predicted entries present, 1 missing, 1 extra
  MISSING proc/boot/libc.so.6 (buildfile source: libc.so.6)
  EXTRA   dev/console (symlink, 9 B) - in the image but not predicted by the buildfile
Verdict: MISMATCH
```

## Quickstart

```console
$ python3 -m ifslens inspect tests/fixtures/good.ifs
$ python3 -m ifslens check   tests/fixtures/broken.ifs   # exit 1
$ python3 -m ifslens build   examples/x86_64-generic.build
$ python3 -m ifslens diff    tests/fixtures/good.ifs tests/fixtures/broken.ifs
$ python3 -m ifslens xref    examples/x86_64-generic.build tests/fixtures/good.ifs
$ python3 -m unittest discover -s tests                  # 19 tests
```

Exit codes are CI-friendly and consistent across commands, and every
command supports `--json`:

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `check` | BOOTABLE | NOT BOOTABLE (error findings) | unparseable |
| `diff` | no differences | differences found | an image is unparseable |
| `xref` | buildfile and image agree | missing and/or extra entries | an input is unparseable |

Fixtures in `tests/fixtures/` are spec-faithful images generated
byte-by-byte by `tools/mkfixture.py` (including a mini compiler for
the binary `.script` format), so the whole pipeline is testable
without an SDP. If the binary fixtures are ever missing from a
checkout, regenerate them deterministically with:

```console
$ python3 tools/mkfixture.py
```

## Why

Every QNX-based product — vehicles, medical devices, trains, robots —
boots from an IFS image. The classic field failure is an image that
*built* fine but doesn't boot: a library silently dropped by a
buildfile search-path miss, a boot script pointing at a missing
binary, a dangling symlink. Today those are found on the bench or in
the field. IFS Lens moves the check to the build pipeline.

## QNX connection (for reviewers)

This is a *Developer Tooling & Host Tools* entry: a host tool that
analyzes software targeting QNX 8.0. The QNX-specific substance is the
implementation itself — `ifslens/ifs.py` (startup header + imagefs
formats from `sys/startup.h` / `sys/image.h`), `ifslens/script.py`
(compiled `script_cmd` decoding), `ifslens/buildfile.py` (the `mkifs`
buildfile grammar), and `examples/x86_64-generic.build`. Formats are
implemented from the published QNX SDP 8.0 documentation
(*Building Embedded Systems*, `mkifs`/`dumpifs` references).

## Status & known limitations

- Validated end-to-end on generated fixtures; validation against a
  real `mkifs`-built image from the free QNX Everywhere SDP 8.0
  (golden diff vs `dumpifs -v`) is the next milestone.
- LZO1X / UCL NRV2B decompression is on the roadmap: such images are
  framed and reported from the startup header, but their payloads are
  not decoded yet, so `check`/`diff`/`xref` exit 2 on them.

## License

MIT — see `LICENSE`.
