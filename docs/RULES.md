# IFS Lens validation rule catalog

Every rule ID implemented in `ifslens/validate.py`, and nothing else.
`ifslens check <image.ifs>` runs all of them; `--json` emits the same
findings as `{rule, severity, subject, message}` objects.

**Verdict and exit codes.** The verdict is `NOT BOOTABLE` when at
least one finding has severity `error`, otherwise `BOOTABLE`
(warnings and info findings do not change the verdict). `check`
exits 0 for BOOTABLE, 1 for NOT BOOTABLE, and 2 when the image
cannot be parsed at all (including LZO/UCL-compressed payloads,
whose decoders are not part of this build).

| Rule | Severity | Subject | Fires when |
|---|---|---|---|
| STRUCT-1 | error | `startup_header` | A startup header is present and its `stored_size` differs from the actual file size (truncated or padded image). |
| STRUCT-2 | error | `image_header` | `image_header.image_size` exceeds the available (decompressed) imagefs data. Note: `parse_image` rejects such images first, so through the CLI this surfaces as exit 2 rather than as a finding. |
| CKSUM-1 | error | `image_trailer` | The stored image trailer checksum differs from the recomputed checksum (32-bit word-sum in target endianness over the uncompressed imagefs stream, trailer excluded). |
| CKSUM-2 | error | `startup_trailer` | A startup header is present and the stored startup trailer checksum differs from the recomputed checksum over the startup section. |
| BOOT-1 | error | `image_header` | `script_ino` is non-zero but matches no dirent, or any non-zero `boot_ino[i]` matches no dirent. |
| BOOT-2 | error | `/proc/boot` | No dirent carries the bootstrap-executable ino bit (`0x20000000`) **and** no regular file whose basename starts with `procnto` exists. |
| SCRIPT-1 | error | the command | An `external` record in the compiled `.script` names a command that resolves neither as an in-image path nor as `/proc/boot/<basename>` (procnto runs script commands with `PATH=/proc/boot`). |
| SCRIPT-2 | warning | the target | A `waitfor`/`reopen` record has an absolute target that is not in the image and is not under `/dev/` (device nodes are exempt because drivers create them at runtime). |
| LINK-1 | error | the symlink path | A symlink's target, resolved relative to the symlink's directory (or the image root for absolute targets), escapes the image or matches no dirent. |
| ELF-1 | error | the ELF path | A startup header is present and an ELF file's `e_machine` differs from the startup header's machine. |
| ELF-2 | error | the ELF path | An ELF file's `DT_NEEDED` library is provided by no file in the image. "Provided" means some regular file's basename or some ELF's `DT_SONAME` equals the needed name, anywhere in the image. |
| ELF-3 | warning | the ELF path | An ELF file's `PT_INTERP` interpreter path does not resolve to a dirent in the image. |
| HYG-1 | error | the path | The same in-image path appears in more than one dirent. |
| HYG-2 | warning | the file path | A regular file is world-writable (permission bits `& 0o002`). |
| HYG-3 | info | the file path | A regular file has setuid and/or setgid bits set (permission bits `& 0o6000`). |

## Notes on scope

- ELF analysis walks program headers (`PT_DYNAMIC`, `PT_INTERP`), not
  section headers, so it works on `mkifs`-stripped binaries.
- ELF-2 is a whole-image closure check, not a search-path simulation:
  a library present anywhere in the image counts as provided, even
  if the runtime loader path would not find it.
- SCRIPT-1/SCRIPT-2 only run when a `.script` is found (via
  `script_ino`, falling back to `proc/boot/.script`); a missing
  script is covered by BOOT-1/BOOT-2 only when the header points at
  one.
- Rules not yet implemented (planned, not in the code): flash-size
  budget, unreachable-file detection, per-directory size rollups in
  the validator. They are deliberately absent from the table above.
