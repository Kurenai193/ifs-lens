"""Parser for QNX IFS (Image File System) images.

Implements the on-disk formats documented in the QNX SDP 8.0
"Building Embedded Systems" guide and the published system headers
``sys/image.h`` / ``sys/startup.h``:

* ``startup_header`` - fixed 256-byte boot header (signature 0x00FF7EEB)
* ``image_header``   - "imagefs" filesystem header
* dirent chain       - ``image_attr`` prefix + per-type body
* trailer checksums  - 32-bit word-sum in target endianness, exactly as
  the mkifs writer accumulates it (over the *uncompressed* stream)

Compression schemes: none and zlib are decoded here; LZO1X / UCL NRV2B
chunk streams are framed and reported (decoders are separate modules).
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

STARTUP_SIGNATURE = 0x00FF7EEB
STARTUP_HEADER_SIZE = 256

COMPRESS_NAMES = {0: "none", 1: "zlib", 2: "lzo", 3: "ucl"}

MACHINE_NAMES = {
    3: "EM_386 (x86)",
    20: "EM_PPC (PowerPC)",
    40: "EM_ARM",
    42: "EM_SH (SuperH)",
    62: "EM_X86_64",
    183: "EM_AARCH64",
}

# image_header flags
IMAGE_FLAGS_BIGENDIAN = 0x01
IMAGE_FLAGS_READONLY = 0x02
IMAGE_FLAGS_INO_BITS = 0x04

# ino high bits (sys/image.h)
INO_PROCESSED_ELF = 0x80000000
INO_RUNONCE_ELF = 0x40000000
INO_BOOTSTRAP_EXE = 0x20000000
INO_MASK = 0x1FFFFFFF

# mode file-type nibble values
S_IFMT = 0o170000
S_IFIFO = 0o010000
S_IFCHR = 0o020000
S_IFDIR = 0o040000
S_IFBLK = 0o060000
S_IFREG = 0o100000
S_IFLNK = 0o120000
S_IFSOCK = 0o140000
S_IFNAM = 0o150000

KIND_NAMES = {
    S_IFREG: "file",
    S_IFDIR: "dir",
    S_IFLNK: "symlink",
    S_IFCHR: "char-device",
    S_IFBLK: "block-device",
    S_IFIFO: "fifo",
    S_IFSOCK: "socket",
    S_IFNAM: "named-special",
}


class IfsError(Exception):
    """Raised when an image cannot be parsed."""


class CompressedPayload(IfsError):
    """The imagefs payload uses a compression scheme whose decoder is
    not available in this build. Carries the startup header so callers
    can still report metadata."""

    def __init__(self, message, startup):
        super().__init__(message)
        self.startup = startup


def qnx_cksum(buf: bytes, endian: str) -> int:
    """mkifs writer checksum: sum (mod 2**32) of the 32-bit words of
    ``buf`` interpreted in target endianness. A trailing partial word
    is ignored, matching the reference writer."""
    n = len(buf) - (len(buf) % 4)
    total = 0
    for (word,) in struct.iter_unpack(endian + "I", buf[:n]):
        total = (total + word) & 0xFFFFFFFF
    return total


@dataclass
class StartupHeader:
    offset: int          # offset of the header inside the file
    endian: str          # "<" little, ">" big (target endianness)
    version: int
    flags1: int
    flags2: int
    header_size: int
    machine: int
    startup_vaddr: int
    paddr_bias: int
    image_paddr: int
    ram_paddr: int
    ram_size: int
    startup_size: int    # header + startup code + trailer
    stored_size: int     # total on-disk size of the whole image
    imagefs_paddr: int
    imagefs_size: int    # uncompressed imagefs size
    preboot_size: int

    @property
    def virtual(self) -> bool:
        return bool(self.flags1 & 0x01)

    @property
    def bigendian(self) -> bool:
        return bool(self.flags1 & 0x02)

    @property
    def compression(self) -> int:
        return (self.flags1 >> 2) & 0x3

    @property
    def compression_name(self) -> str:
        return COMPRESS_NAMES[self.compression]

    @property
    def machine_name(self) -> str:
        return MACHINE_NAMES.get(self.machine, f"machine {self.machine}")


@dataclass
class Entry:
    path: str
    ino: int
    mode: int
    uid: int
    gid: int
    mtime: int
    kind: str                       # see KIND_NAMES values
    size: int = 0                   # file size (regular files)
    offset: int = 0                 # file data offset from image header
    sym_target: str | None = None   # symlink target
    dev: int = 0
    rdev: int = 0
    extattr_offset: int = 0

    @property
    def perms(self) -> int:
        return self.mode & 0o7777

    @property
    def is_bootstrap(self) -> bool:
        return bool(self.ino & INO_BOOTSTRAP_EXE)

    @property
    def basename(self) -> str:
        return self.path.rsplit("/", 1)[-1]


@dataclass
class ImageHeader:
    flags: int
    image_size: int
    hdr_dir_size: int
    dir_offset: int
    boot_ino: list[int]
    script_ino: int
    chain_paddr: int
    mountflags: int
    mountpoint: str

    @property
    def bigendian(self) -> bool:
        return bool(self.flags & IMAGE_FLAGS_BIGENDIAN)


@dataclass
class Image:
    startup: StartupHeader | None
    header: ImageHeader
    entries: list[Entry]
    fs: bytes                       # decompressed imagefs bytes
    file_size: int                  # size of the .ifs file on disk
    stored_image_cksum: int
    computed_image_cksum: int
    stored_startup_cksum: int | None = None
    computed_startup_cksum: int | None = None

    # -- lookups -----------------------------------------------------
    def by_path(self, path: str) -> Entry | None:
        path = path.strip("/")
        for e in self.entries:
            if e.path == path:
                return e
        return None

    def by_ino(self, ino: int) -> Entry | None:
        for e in self.entries:
            if e.ino == ino:
                return e
        return None

    def file_bytes(self, entry: Entry) -> bytes:
        return self.fs[entry.offset:entry.offset + entry.size]

    @property
    def endian(self) -> str:
        return ">" if self.header.bigendian else "<"


# --------------------------------------------------------------------
# parsing

def _find_startup_header(data: bytes) -> tuple[int, str] | None:
    """Scan for the startup header signature in either byte order and
    validate it the way dumpifs does (header_size must be 256)."""
    limit = len(data) - STARTUP_HEADER_SIZE
    off = 0
    while off <= limit:
        le = struct.unpack_from("<I", data, off)[0]
        be = struct.unpack_from(">I", data, off)[0]
        endian = None
        if le == STARTUP_SIGNATURE:
            endian = "<"
        elif be == STARTUP_SIGNATURE:
            endian = ">"
        if endian is not None:
            header_size = struct.unpack_from(endian + "H", data, off + 8)[0]
            if header_size == STARTUP_HEADER_SIZE:
                return off, endian
        off += 4
    return None


def _parse_startup_header(data: bytes, off: int, endian: str) -> StartupHeader:
    f = struct.unpack_from(endian + "HBBHH" + "I" * 9 + "H", data, off + 4)
    return StartupHeader(
        offset=off, endian=endian,
        version=f[0], flags1=f[1], flags2=f[2], header_size=f[3],
        machine=f[4], startup_vaddr=f[5], paddr_bias=f[6],
        image_paddr=f[7], ram_paddr=f[8], ram_size=f[9],
        startup_size=f[10], stored_size=f[11], imagefs_paddr=f[12],
        imagefs_size=f[13], preboot_size=f[14],
    )


def _decompress_payload(startup: StartupHeader, region: bytes) -> bytes:
    """Return the uncompressed imagefs bytes for the payload region
    that follows the startup section."""
    comp = startup.compression
    if comp == 0:
        return region[:startup.imagefs_size]
    if comp == 1:
        try:
            return zlib.decompress(region)
        except zlib.error as exc:
            raise IfsError(f"zlib decompression failed: {exc}") from exc
    # LZO / UCL: chunk stream of big-endian u16 lengths, 0x0000 ends it.
    chunks = 0
    pos = 0
    while pos + 2 <= len(region):
        (n,) = struct.unpack_from(">H", region, pos)
        pos += 2
        if n == 0:
            break
        chunks += 1
        pos += n
    raise CompressedPayload(
        f"imagefs is {startup.compression_name}-compressed "
        f"({chunks} chunks, {startup.imagefs_size} bytes uncompressed); "
        f"the {startup.compression_name} decoder is not part of this build",
        startup,
    )


def _cstring(buf: bytes, start: int, limit: int) -> str:
    end = buf.find(b"\x00", start, limit)
    if end == -1:
        end = limit
    return buf[start:end].decode("utf-8", errors="replace")


def _parse_imagefs(fs: bytes) -> tuple[ImageHeader, list[Entry]]:
    if len(fs) < 88 or fs[:7] != b"imagefs":
        raise IfsError("imagefs signature not found")
    flags = fs[7]
    endian = ">" if flags & IMAGE_FLAGS_BIGENDIAN else "<"
    (image_size, hdr_dir_size, dir_offset) = struct.unpack_from(endian + "III", fs, 8)
    boot_ino = list(struct.unpack_from(endian + "IIII", fs, 20))
    (script_ino, chain_paddr) = struct.unpack_from(endian + "II", fs, 36)
    (mountflags,) = struct.unpack_from(endian + "I", fs, 84)
    mountpoint = _cstring(fs, 88, min(len(fs), dir_offset if dir_offset > 88 else len(fs)))
    header = ImageHeader(
        flags=flags, image_size=image_size, hdr_dir_size=hdr_dir_size,
        dir_offset=dir_offset, boot_ino=boot_ino, script_ino=script_ino,
        chain_paddr=chain_paddr, mountflags=mountflags, mountpoint=mountpoint,
    )

    entries: list[Entry] = []
    pos = dir_offset
    end = min(hdr_dir_size, len(fs))
    while pos + 24 <= end:
        (dsize, extattr, ino, mode, gid, uid, mtime) = struct.unpack_from(
            endian + "HHIIIII", fs, pos)
        if dsize == 0:
            break
        if dsize < 24 or pos + dsize > len(fs):
            raise IfsError(f"dirent at {pos:#x} has invalid size {dsize}")
        body = pos + 24
        limit = pos + dsize
        ftype = mode & S_IFMT
        kind = KIND_NAMES.get(ftype, f"unknown-{ftype:#o}")
        entry = Entry(path="", ino=ino, mode=mode, uid=uid, gid=gid,
                      mtime=mtime, kind=kind, extattr_offset=extattr)
        if ftype == S_IFREG:
            entry.offset, entry.size = struct.unpack_from(endian + "II", fs, body)
            entry.path = _cstring(fs, body + 8, limit)
        elif ftype == S_IFLNK:
            sym_offset, sym_size = struct.unpack_from(endian + "HH", fs, body)
            path_start = body + 4
            entry.path = _cstring(fs, path_start, limit)
            tgt_start = path_start + sym_offset
            entry.sym_target = _cstring(fs, tgt_start,
                                        min(limit, tgt_start + sym_size + 1))
        elif ftype in (S_IFCHR, S_IFBLK, S_IFIFO, S_IFNAM, S_IFSOCK):
            entry.dev, entry.rdev = struct.unpack_from(endian + "II", fs, body)
            entry.path = _cstring(fs, body + 8, limit)
        else:  # dirs and anything else: path follows the attr directly
            entry.path = _cstring(fs, body, limit)
        entries.append(entry)
        pos += dsize
    return header, entries


def parse_image(data: bytes) -> Image:
    """Parse a complete IFS image (bootable or bare imagefs)."""
    file_size = len(data)
    startup = None
    stored_startup_cksum = None
    computed_startup_cksum = None

    if data[:7] == b"imagefs":
        fs = data
    else:
        found = _find_startup_header(data)
        if found is None:
            raise IfsError(
                "no startup header (signature 0x00FF7EEB) and no bare "
                "imagefs signature found - not a QNX IFS image")
        spos, endian = found
        startup = _parse_startup_header(data, spos, endian)
        payload_start = spos + startup.startup_size
        payload_end = spos + startup.stored_size
        region = data[payload_start:payload_end]
        fs = _decompress_payload(startup, region)
        # startup trailer: last 4 bytes of the startup section
        if startup.startup_size >= 4:
            body = data[spos:spos + startup.startup_size - 4]
            (stored_startup_cksum,) = struct.unpack_from(
                endian + "I", data, spos + startup.startup_size - 4)
            computed_startup_cksum = qnx_cksum(body, endian)

    header, entries = _parse_imagefs(fs)
    if header.image_size > len(fs):
        raise IfsError(
            f"image_size {header.image_size} exceeds available "
            f"imagefs data {len(fs)}")
    img_body = fs[:header.image_size - 4]
    (stored_image_cksum,) = struct.unpack_from(
        header_endian(header) + "I", fs, header.image_size - 4)
    computed_image_cksum = qnx_cksum(img_body, header_endian(header))

    return Image(
        startup=startup, header=header, entries=entries, fs=fs,
        file_size=file_size,
        stored_image_cksum=stored_image_cksum,
        computed_image_cksum=computed_image_cksum,
        stored_startup_cksum=stored_startup_cksum,
        computed_startup_cksum=computed_startup_cksum,
    )


def header_endian(header: ImageHeader) -> str:
    return ">" if header.bigendian else "<"
