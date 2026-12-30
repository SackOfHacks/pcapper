"""PowerShell, by what proves it: scripts that crossed the wire, command lines
that start it or are written in it, and remoting sessions, whose requests name
the client's version. The files, command lines and sessions are read by
:mod:`pcapper.files`, :mod:`pcapper.command_lines` and :mod:`pcapper.winrm`,
which raise the findings too; here they stand together."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional

from .command_lines import CommandLine, analyze_command_lines, command_findings
from .files import FileArtifact, _Findings, _judge, analyze_files, is_partial_artifact
from .pcap_cache import PcapMeta
from .progress import run_with_busy_status
from .utils import call_with_packet_view, fan_out, memoize_analysis
from .winrm import WinrmSession, analyze_winrm, shortened

_SCRIPT = "PowerShell script"
# What makes a command line PowerShell's: its name, a cmdlet, a variable that
# is set or asked for something, a .NET class.
_POWERSHELL_RE = re.compile(
    r"\b(?:powershell|pwsh)\b|\b(?:iex|iwr|irm|invoke-\w+|start-bitstransfer)\b|\$\w+\s*=[^=]|\$\w+\.\w+\(|\[[\w.]+\]::", re.IGNORECASE)
# What a line of a script does, by the name of the rule that found it.
_DOES = {
    "Download command": "downloads", "Invoke-Expression command": "runs text as code", "Base64 decoding command": "decodes Base64",
    "Encoded PowerShell command": "starts encoded PowerShell", "PowerShell command": "starts PowerShell",
    "Windows shell command": "starts the Windows shell", "Scheduled task command": "makes a scheduled task", "Run key command": "sets a Run key",
    "Backup deletion command": "deletes backups", "Recovery disabling command": "switches off recovery", "Credential dumping command": "dumps credentials", "Service creation command": "makes a service",
    "Event log clearing command": "clears event logs", "Account change command": "changes accounts", "Rundll32 command": "starts a DLL",
}


@dataclass
class PowershellScript:
    name: str
    src: str
    dst: str
    protocol: str
    host: str
    size: int
    sha256: str
    whole: bool  # else the hash is that of a part
    packet: int
    ts: Optional[float] = None
    does: list[str] = field(default_factory=list)
    lines: list[str] = field(default_factory=list)  # that show it, as they begin


@dataclass
class PowershellSummary:
    path: Path
    scripts: list[PowershellScript] = field(default_factory=list)
    commands: list[CommandLine] = field(default_factory=list)  # those of the scripts left out
    sessions: list[WinrmSession] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _of_script(item: FileArtifact, others: list[FileArtifact], commands: list[CommandLine]) -> list[CommandLine]:
    """The command lines that are code of a script: those its connection
    carried from its first packet on, up to the next file."""
    flow = (item.src_ip, item.dst_ip, item.src_port, item.dst_port)
    after = [other.packet_index for other in others
             if (other.src_ip, other.dst_ip, other.src_port, other.dst_port) == flow and other.packet_index > item.packet_index]
    stop = min(after, default=1 << 62)
    return [command for command in commands
            if (command.src, command.dst, command.src_port, command.dst_port) == flow and item.packet_index <= command.packet < stop]


def _script(item: FileArtifact) -> PowershellScript:
    return PowershellScript(
        item.filename, item.src_ip, item.dst_ip, item.protocol, item.hostname or "", item.size_bytes or 0, item.sha256 or "",
        not is_partial_artifact(item),
        item.packet_index, item.ts, list(dict.fromkeys(_DOES.get(what, what.lower()) for what, _line in item.code)),
        [line for _what, line in item.code])


@fan_out
@memoize_analysis
def analyze_powershell(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None,
) -> PowershellSummary:
    if show_status:
        return run_with_busy_status(path, True, "PowerShell", analyze_powershell, path, show_status=False, packets=packets, meta=meta)

    files, lines, winrm = (call_with_packet_view(analyze, path, packets=packets, meta=meta, show_status=False)
                           for analyze in (analyze_files, analyze_command_lines, analyze_winrm))
    items = [item for item in files.artifacts if item.file_type == _SCRIPT]
    in_scripts = {id(command) for item in items for command in _of_script(item, files.artifacts, lines.commands)}
    theirs = [command for command in lines.commands if id(command) in in_scripts or _POWERSHELL_RE.search(command.text)]
    sessions = [replace(row) for row in winrm.sessions if row.use == "PowerShell"]
    ends = {(row.client, row.server) for row in sessions}
    told = {"Files": _judge(_Findings(), items),  # what --files says of these
            "Commands": command_findings([replace(one, text=shortened(one.text), decoded=shortened(one.decoded)) for one in theirs]),
            "WinRM": [item for item in winrm.detections if (item["src"], item["dst"]) in ends or not item["dst"]
                      and item["src"] in {row.client for row in sessions}]}
    times = [ts for ts in (*(item.ts for item in items), *(command.ts for command in theirs), *(row.first_seen for row in sessions),
                           *(row.last_seen for row in sessions)) if ts is not None]
    return PowershellSummary(
        path=path,
        scripts=[_script(item) for item in items],
        commands=[command for command in theirs if id(command) not in in_scripts],
        sessions=sessions,
        detections=[{**item, "from": item.get("from", source)} for source, items_ in told.items() for item in items_],
        errors=list(dict.fromkeys(error for part in (files, lines, winrm) for error in part.errors)),
        first_seen=min(times, default=None),
        last_seen=max(times, default=None),
    )
