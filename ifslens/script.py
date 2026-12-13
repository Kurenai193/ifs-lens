"""Decoder for the compiled QNX boot script (``.script``).

mkifs compiles the textual boot script from the buildfile into binary
``script_cmd`` records (see ``sys/image.h``). This module reconstructs
the human-readable boot sequence: external commands with their argv,
environment, scheduling policy/priority, waitfor/reopen gates,
display messages, procmgr symlinks and APS partition definitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field

TYPE_NAMES = {
    0: "external",
    1: "waitfor",
    2: "reopen",
    3: "display_msg",
    4: "procmgr_symlink",
    5: "sched_aps",
}

POLICY_NAMES = {0: "nochange", 1: "FIFO", 2: "RR", 3: "OTHER"}

FLAG_BITS = [
    (0x01, "extsched"),
    (0x02, "session"),
    (0x04, "sched_set"),
    (0x08, "cpu_set"),
    (0x20, "background"),
    (0x40, "kdebug"),
]


@dataclass
class ScriptCommand:
    type: int
    type_name: str
    # external
    command: str = ""
    argv: list[str] = field(default_factory=list)
    env: list[str] = field(default_factory=list)
    flags: int = 0
    policy: int = 0
    priority: int = 0
    cpu: int = 0
    # waitfor / reopen
    target: str = ""
    timeout_s: float | None = None
    # display_msg
    message: str = ""
    # procmgr_symlink
    link_src: str = ""
    link_dest: str = ""
    # sched_aps
    aps_name: str = ""
    aps_budget: int = 0
    aps_critical: int = 0

    def flag_names(self) -> list[str]:
        return [name for bit, name in FLAG_BITS if self.flags & bit]

    @property
    def background(self) -> bool:
        return bool(self.flags & 0x20)

    def describe(self) -> str:
        """One-line reconstruction, close to the buildfile source form."""
        if self.type == 0:
            parts = []
            extras = []
            if self.argv and self.argv[0] != self.command.rsplit("/", 1)[-1]:
                extras.append(f"argv0={self.argv[0]}")
            if self.flags & 0x02:
                extras.append("+session")
            if self.flags & 0x40:
                extras.append("+debug")
            if self.flags & 0x04:
                extras.append(
                    f"priority={self.priority}{POLICY_NAMES.get(self.policy, '?')}")
            if self.flags & 0x08:
                extras.append(f"cpu={self.cpu}")
            if extras:
                parts.append("[ " + " ".join(extras) + " ]")
            parts.extend(self.env)
            parts.append(self.command)
            parts.extend(self.argv[1:])
            line = " ".join(parts)
            if self.background:
                line += " &"
            return line
        if self.type in (1, 2):
            verb = "waitfor" if self.type == 1 else "reopen"
            if self.timeout_s is not None:
                return f"{verb} {self.timeout_s:.1f} {self.target}"
            return f"{verb} {self.target}"
        if self.type == 3:
            return f"display_msg '{self.message}'"
        if self.type == 4:
            return f"procmgr_symlink '{self.link_src}' '{self.link_dest}'"
        if self.type == 5:
            return (f"sched_aps {self.aps_name} budget={self.aps_budget} "
                    f"critical={self.aps_critical}")
        return f"<unknown script type {self.type}>"


def _read_strings(buf: bytes, start: int, limit: int) -> list[str]:
    out = []
    pos = start
    while pos < limit:
        end = buf.find(b"\x00", pos, limit)
        if end == -1:
            end = limit
        out.append(buf[pos:end].decode("utf-8", errors="replace"))
        pos = end + 1
    return out


def decode_script(data: bytes) -> list[ScriptCommand]:
    """Decode a compiled .script file body into ScriptCommand records."""
    cmds: list[ScriptCommand] = []
    off = 0
    while off + 4 <= len(data):
        size = data[off] | (data[off + 1] << 8)
        typ = data[off + 2]
        if size == 0:
            break
        rec = data[off:off + size]
        if len(rec) < size:
            break
        cmd = ScriptCommand(type=typ, type_name=TYPE_NAMES.get(typ, f"type-{typ}"))
        if typ == 0:  # external: hdr(4) cpu flags extsched(2) policy priority argc envc, strings at 12
            if size >= 12:
                cmd.cpu = rec[4]
                cmd.flags = rec[5]
                cmd.policy = rec[8]
                cmd.priority = rec[9]
                argc = rec[10]
                envc = rec[11]
                strings = _read_strings(rec, 12, size)
                if strings:
                    cmd.command = strings[0]
                    cmd.argv = strings[1:1 + argc]
                    cmd.env = strings[1 + argc:1 + argc + envc]
        elif typ in (1, 2):  # waitfor / reopen
            checks = rec[4] | (rec[5] << 8)
            cmd.timeout_s = checks / 10.0 if checks else None
            cmd.target = _read_strings(rec, 6, size)[0] if size > 6 else ""
        elif typ == 3:
            cmd.message = _read_strings(rec, 4, size)[0] if size > 4 else ""
        elif typ == 4:
            strings = _read_strings(rec, 4, size)
            cmd.link_src = strings[0] if strings else ""
            cmd.link_dest = strings[1] if len(strings) > 1 else ""
        elif typ == 5:
            cmd.aps_budget = rec[5] if size > 5 else 0
            cmd.aps_critical = (rec[6] | (rec[7] << 8)) if size > 7 else 0
            cmd.aps_name = _read_strings(rec, 9, size)[0] if size > 9 else ""
        cmds.append(cmd)
        off += size
    return cmds
