"""Parser for mkifs buildfiles (``*.build``).

Implements the grammar documented in the QNX SDP 8.0 "OS Image
Buildfiles" chapter and the mkifs utility reference:

* ``#`` comments (a ``#`` at line start or preceded by whitespace)
* attribute blocks: a line holding only ``[attr=value +flag ...]``
  sets attributes for the lines that follow; successive attribute
  lines merge (a repeated key replaces the earlier value), and an
  empty ``[]`` line resets them. ``[prefix=/proc/boot]`` therefore
  stays in effect across a following ``[data=copy]`` line.
* per-line attribute prefixes: ``[attrs] path = hostpath``
* file assignments: ``imagepath = hostpath``, ``imagepath`` alone,
  and inline files: ``imagepath = {`` ... raw lines ... ``}``
* the special ``.bootstrap`` and ``.script`` inline blocks
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_ATTR_RE = re.compile(r"\[([^\]]*)\]\s*")
_VAR_RE = re.compile(r"\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


@dataclass
class BuildEntry:
    image_path: str
    host_path: str | None          # None for inline files
    attrs: list[str]               # effective attributes (block + line)
    lineno: int
    inline: list[str] | None = None  # raw lines for inline files

    @property
    def is_bootstrap(self) -> bool:
        return self.image_path.endswith(".bootstrap")

    @property
    def is_script(self) -> bool:
        return self.image_path.endswith(".script")

    def attr(self, name: str) -> str | None:
        """Value of a ``name=value`` attribute, or None."""
        prefix = name + "="
        for a in reversed(self.attrs):
            if a.startswith(prefix):
                return a[len(prefix):]
        return None

    @property
    def resolved_path(self) -> str | None:
        """The in-image path mkifs would give this entry.

        ``[prefix=...]`` is prepended to relative image paths.
        ``.bootstrap`` itself is not an imagefs entry (see
        :meth:`BuildFile.predicted_manifest`), so it resolves to
        None; a ``.script`` with no prefix lands in ``/proc/boot``.
        """
        if self.is_bootstrap:
            return None
        path = self.image_path.strip()
        if path.startswith("/"):
            return path.strip("/")
        prefix = self.attr("prefix")
        if prefix:
            base = prefix.strip("/")
            return f"{base}/{path}" if base else path
        if self.is_script:
            return "proc/boot/.script"
        return path


@dataclass
class BuildFile:
    entries: list[BuildEntry] = field(default_factory=list)
    variables: set[str] = field(default_factory=set)

    @property
    def bootstrap(self) -> BuildEntry | None:
        for e in self.entries:
            if e.is_bootstrap:
                return e
        return None

    @property
    def script(self) -> BuildEntry | None:
        for e in self.entries:
            if e.is_script:
                return e
        return None

    def script_commands(self) -> list[str]:
        """First token of each non-empty line of the .script block -
        the commands the boot script will run, in order."""
        script = self.script
        if script is None or script.inline is None:
            return []
        out = []
        for raw in script.inline:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            line = _ATTR_RE.sub("", line).strip()
            # skip leading environment assignments (VAR=value cmd ...)
            tokens = line.split()
            idx = 0
            while idx < len(tokens) and "=" in tokens[idx] \
                    and not tokens[idx].startswith("/"):
                idx += 1
            if idx < len(tokens):
                out.append(tokens[idx])
        return out

    def duplicates(self) -> list[str]:
        """Resolved image paths predicted more than once."""
        seen: dict[str, int] = {}
        dups = []
        for item in self.predicted_manifest():
            path = item["path"]
            if path in seen and path not in dups:
                dups.append(path)
            seen[path] = seen.get(path, 0) + 1
        return dups

    def predicted_manifest(self) -> list[dict]:
        """The entries mkifs should put in the image, in buildfile
        order: ``{"path", "source", "host_path", "inline"}`` dicts.

        The ``.bootstrap`` block contributes its executables under
        ``/proc/boot`` (the kernel, e.g. ``procnto-smp-instr``); the
        ``startup-*`` program becomes the startup section, not an
        imagefs entry, so it is not predicted. Directory entries are
        implicit in mkifs output and are not predicted either.
        """
        out: list[dict] = []
        for e in self.entries:
            if e.is_bootstrap:
                for raw in (e.inline or []):
                    line = _ATTR_RE.sub("", _strip_comment(raw)).strip()
                    if not line:
                        continue
                    tokens = line.split()
                    idx = 0
                    while idx < len(tokens) and "=" in tokens[idx] \
                            and not tokens[idx].startswith("/"):
                        idx += 1
                    if idx >= len(tokens):
                        continue
                    name = tokens[idx].rsplit("/", 1)[-1]
                    if name.startswith("startup-"):
                        continue
                    out.append({
                        "path": f"proc/boot/{name}",
                        "source": ".bootstrap",
                        "host_path": tokens[idx],
                        "inline": False,
                    })
                continue
            out.append({
                "path": e.resolved_path,
                "source": "buildfile",
                "host_path": e.host_path,
                "inline": e.inline is not None,
            })
        return out


def _strip_comment(line: str) -> str:
    for i, ch in enumerate(line):
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _attr_key(attr: str) -> str:
    if "=" in attr:
        return attr.split("=", 1)[0]
    return attr.lstrip("+-")


def _merge_attrs(base: list[str], new: list[str]) -> list[str]:
    """Merge attribute lists; a later attribute with the same key
    (``prefix=``, ``+script``/``-script``, ...) replaces the earlier."""
    merged = list(base)
    for attr in new:
        key = _attr_key(attr)
        merged = [a for a in merged if _attr_key(a) != key]
        merged.append(attr)
    return merged


def _split_attrs(line: str) -> tuple[list[str], str]:
    attrs: list[str] = []
    rest = line.strip()
    while rest.startswith("["):
        m = _ATTR_RE.match(rest)
        if not m:
            break
        attrs.extend(m.group(1).split())
        rest = rest[m.end():].strip()
    return attrs, rest


def parse_buildfile(text: str) -> BuildFile:
    bf = BuildFile()
    block_attrs: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        line = _strip_comment(raw).strip()
        if not line:
            continue
        attrs, rest = _split_attrs(line)
        if not rest:
            # Attribute-only line: merges into the block attributes
            # (so [prefix=...] survives a following [data=copy]);
            # an empty [] line resets them.
            block_attrs = _merge_attrs(block_attrs, attrs) if attrs else []
            continue
        effective = _merge_attrs(block_attrs, attrs)
        if "=" in rest:
            image_path, _, rhs = rest.partition("=")
            image_path = image_path.strip()
            rhs = rhs.strip()
            for m in _VAR_RE.finditer(rhs):
                bf.variables.add(m.group(1) or m.group(2))
            if rhs == "{":
                inline = []
                while i < len(lines):
                    inner = lines[i]
                    i += 1
                    if inner.strip() == "}":
                        break
                    inline.append(inner)
                bf.entries.append(BuildEntry(
                    image_path=image_path, host_path=None,
                    attrs=effective, lineno=i, inline=inline))
            else:
                bf.entries.append(BuildEntry(
                    image_path=image_path, host_path=rhs or None,
                    attrs=effective, lineno=i))
        else:
            # bare path: file included under its own name
            bf.entries.append(BuildEntry(
                image_path=rest, host_path=rest,
                attrs=effective, lineno=i))
    return bf
