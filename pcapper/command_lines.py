"""Command lines in what a capture carries, read strictly and for every report
alike. "PowerShell" is a folder, a link or a syntax highlighter far more often
than a command, and four given letters turn up in any compressed image; so
each rule asks for what makes the word a command: the option, the address or
the bracket behind it."""

from __future__ import annotations

import base64
import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Any, NamedTuple, Optional
from urllib.parse import unquote_plus

from .pcap_cache import PcapMeta, frame_number, iter_packets
from .small_segments import WholeSegments
from .utils import memoize_analysis, plural, time_of, transport_of


class Command(NamedTuple):
    severity: str
    what: str  # what it does: the title of its finding
    attack: str  # the technique
    text: str  # the line it stands on


_CMD = r"(?:\bcmd(?:\.exe)?|%comspec%)[\"']?"
# The blanks behind it in one piece: what follows cannot share them out in every way.
_POWERSHELL = r"\b(?:powershell|pwsh)(?:\.exe)?[\"']?(?=(?P<gap>[ \t]+))(?P=gap)"
_CMDLET = r"(?:add|clear|copy|get|import|invoke|new|out|remove|set|start|stop|test|write)-[a-z]{3,}"
_PS_OPTION = (
    r"[-/](?:v|version|nop|noprofile|nol|nologo|noni|noninteractive|noexit|w|win|windowstyle|ep|ex|exec|executionpolicy"
    r"|e|ec|en|enc|encodedcommand|c|command|f|file|sta|mta|inputformat|outputformat)\b"
)
# The gravest first: a line that several rules meet goes by the first. A line
# needs one of the words behind the technique to meet the rule: looking for
# them comes first, since it costs far less than the rule.
_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    ("high", "Backup deletion command", "T1490", "vssadmin|wmic|wbadmin|diskshadow|win32_shadowcopy",
     r"\bvssadmin(?:\.exe)?[\"']?[ \t]+(?:delete[ \t]+shadows|resize[ \t]+shadowstorage)\b|\bwbadmin(?:\.exe)?[\"']?[ \t]+delete\b"
     r"|\bwmic(?:\.exe)?[\"']?[ \t](?:[^\r\n&|]{0,80}[ \t])?shadowcopy[ \t](?:[^\r\n&|]{0,80}[ \t])?delete\b"
     r"|\bdiskshadow(?:\.exe)?[\"']?[ \t][^\r\n&|]{0,80}\bdelete[ \t]+shadows\b"
     r"|\bwin32_shadowcopy\b[^\r\n]{0,200}(?:\.delete\(|\bremove-(?:wmiobject|ciminstance)\b)"
     r"|\bremove-(?:wmiobject|ciminstance)\b[^\r\n]{0,120}\bwin32_shadowcopy\b"),
    ("high", "Recovery disabling command", "T1490", "bcdedit|reagentc",
     r"\bbcdedit(?:\.exe)?[\"']?[ \t]+[/-]set[ \t]+(?:[\"']?\{[\w-]{1,40}\}[\"']?[ \t]+)?"
     r"(?:recoveryenabled[ \t]+(?:no|off|0|false)|bootstatuspolicy[ \t]+ignoreallfailures)\b"
     r"|\breagentc(?:\.exe)?[\"']?[ \t]+/disable\b"),
    ("high", "Credential dumping command", "T1003", "sekurlsa::|procdump|reg save|reg.exe save",
     r"\bsekurlsa::|\bprocdump(?:64)?(?:\.exe)?[ \t][^\r\n]{0,80}\blsass"
     r"|\breg(?:\.exe)?[ \t]+save[ \t]+(?:hklm|hkey_local_machine)\\(?:sam|system|security)\b"),
    ("high", "Event log clearing command", "T1685.005", "wevtutil", r"\bwevtutil(?:\.exe)?[ \t]+(?:cl|clear-log)[ \t]"),
    ("high", "Reverse shell command", "T1059.004", "sh -i|/dev/tcp/|nc |nc.exe |ncat |ncat.exe |netcat ",
     r"\b(?:ba|da|z|k)?sh[ \t]+-i\b|/dev/tcp/[\w.]+/\d"
     r"|\b(?:nc|ncat|netcat)(?:\.exe)?[ \t][^\r\n]{0,60}(?<=[ \t])-[a-z]{0,4}[ec][ \t]+\S*(?:sh|cmd|powershell)\b"),
    ("high", "Impacket-style remote command", "T1059.003", "cmd|%comspec%", _CMD + r"[ \t]+/q[ \t]+/c[ \t]+\S"),
    ("high", "WMI process creation command", "T1047", "wmic",
     r"\bwmic(?:\.exe)?[ \t][^\r\n]{0,120}\bprocess[ \t]+call[ \t]+create\b"),
    ("high", "PsExec command", "T1569.002", "psexec", r"\bpsexec(?:64)?(?:\.exe)?[ \t][^\r\n]{0,60}\\\\\w"),
    ("high", "Regsvr32 scriptlet command", "T1218.010", "regsvr32", r"\bregsvr32(?:\.exe)?[ \t][^\r\n]{0,80}/i:"),
    ("high", "Mshta script command", "T1218.005", "mshta",
     r"\bmshta(?:\.exe)?[\"']?[ \t]+[\"']?(?:https?:|javascript:|vbscript:|\\\\)"),
    ("high", "Encoded PowerShell command", "T1027.010", "powershell|pwsh",
     _POWERSHELL + r"(?:[^\r\n]{0,200}?[ \t])?[-/]e(?:c|n|nc|ncodedcommand)?[ \t]+[\"']?[a-z0-9+/]{16}"),
    ("high", "Download command", "T1105",
     "downloadstring|downloadfile|downloaddata|bitstransfer|iwr |irm |invoke-|certutil|bitsadmin",
     r"\.[\"']?download(?:string|file|data)[\"']?[ \t]*(?:\(|\.invoke)|\bstart-bitstransfer[ \t]"
     r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)[ \t]+(?:-uri[ \t]+)?[\"'$(]*https?://"
     r"|\bcertutil(?:\.exe)?[ \t][^\r\n]{0,80}-(?:urlcache|verifyctl)\b|\bbitsadmin(?:\.exe)?[ \t][^\r\n]{0,80}/(?:transfer|addfile)\b"),
    ("high", "Run key command", "T1547.001", "currentversion\\run",
     r"\breg(?:\.exe)?[ \t]+add[ \t][^\r\n]{0,160}\\currentversion\\run"),
    ("high", "Account change command", "T1098", "/add",
     r"\bnet1?(?:\.exe)?[ \t]+(?:user|localgroup|group)[ \t][^\r\n]{1,120}/add\b"),
    ("warning", "Curl or wget command", "T1105", "curl |curl.exe |wget |wget.exe ",
     r"\b(?:curl|wget)(?:\.exe)?[ \t][^\r\n]{0,120}?(?:https?|ftp)://"),
    ("warning", "Service creation command", "T1543.003", "binpath",
     r"\bsc(?:\.exe)?[ \t]+(?:\\\\\S+[ \t]+)?(?:create|config)[ \t][^\r\n]{0,120}\bbinpath[ \t]*="),
    ("warning", "Scheduled task command", "T1053.005", "schtasks",
     r"\bschtasks(?:\.exe)?[ \t][^\r\n]{0,60}/(?:create|change|run)\b"),
    ("warning", "PowerShell command", "T1059.001", "powershell|pwsh",
     _POWERSHELL + rf"(?:{_PS_OPTION}|\$\w|&[ \t]*[{{('\"$]|(?:[\"'{{(]+[ \t]*)?(?:iex\b|{_CMDLET}|\[)|\S{{1,200}}\.ps1\b)"),
    ("warning", "Invoke-Expression command", "T1059.001", "iex|invoke-expression",
     r"\b(?:iex|invoke-expression)[ \t]*[(\"'$&][^\r\n]{8}|\|[ \t]*(?:iex|invoke-expression)\b[^\r\n]{0,8}(?:;|$)"),
    ("warning", "Base64 decoding command", "T1140", "frombase64string|certutil|base64 -",
     r"\bfrombase64string[ \t]*\(|\bcertutil(?:\.exe)?[ \t][^\r\n]{0,80}-decode\b|\bbase64[ \t]+(?:-d|-D|--decode)\b"),
    ("warning", "Windows shell command", "T1059.003", "cmd|%comspec%",
     _CMD + r"(?:[ \t]+/[a-z](?::\w+)?)*[ \t]+/[ck][ \t]*(?:[\"'][ \t]*)?[\w%\\(@]"),
    ("warning", "Unix shell command", "T1059.004", "/bin/", r"/bin/(?:ba|da|z|k)?sh[ \t]+-c[ \t]"),
    ("warning", "Rundll32 command", "T1218.011", "rundll32", r"\brundll32(?:\.exe)?[\"']?[ \t]+[^\r\n,]{1,160},[ \t]*[#\w]"),
    ("warning", "Rights listing command", "T1033", "whoami", r"\bwhoami(?:\.exe)?[ \t]+/(?:all|priv|groups|user)\b"),
)
# What a command does, by the name of its rule, for a line that does several things.
DOES = {
    "Download command": "downloads", "Invoke-Expression command": "runs text as code", "Base64 decoding command": "decodes Base64",
    "Encoded PowerShell command": "starts encoded PowerShell", "PowerShell command": "starts PowerShell",
    "Windows shell command": "starts the Windows shell", "Scheduled task command": "makes a scheduled task", "Run key command": "sets a Run key",
    "Backup deletion command": "deletes backups", "Recovery disabling command": "switches off recovery",
    "Credential dumping command": "dumps credentials", "Service creation command": "makes a service",
    "Event log clearing command": "clears event logs", "Account change command": "changes accounts", "Rundll32 command": "starts a DLL",
}
# Of these a line that does more than one is told with all of them; the other rules say how it is started.
_ACTS = frozenset({"Backup deletion command", "Recovery disabling command", "Credential dumping command", "Event log clearing command",
                   "Download command", "Run key command", "Account change command"})
_COMPILED = tuple((*rule[:3], tuple(rule[3].split("|")), re.compile(rule[4], re.IGNORECASE | re.MULTILINE)) for rule in _RULES)
_WORDS = tuple(sorted({word.encode() for rule in _COMPILED for word in rule[3]}))
# A program's own text, with a place for what it fills in, a page's, and the
# listing of a registry.
_NO_COMMAND_RE = re.compile(
    r"%[lw]?s(?![A-Za-z])|%S(?![A-Za-z])|(?i:<(?:br|/?(?:p|li|td|pre|code|span|div|b|strong|em))\b)|^REG_(?:EXPAND_)?SZ\b")
_LINE_END_RE, _GAP_RE = re.compile(r"[\r\n]"), re.compile(r"[ \t]+")
_MOST_BEFORE, _MOST_TEXT = 400, 65536
# The beginning of a line that hands the rest to the shell of Windows, and what matters to that in it: an escape, a
# text in quotation marks (or a mark that nothing closes), a redirection, what joins two commands.
_TO_CMD_RE = re.compile(r"(?i)\s*[\"']?(?:%comspec%|(?:[^\s\"'&|<>]{0,200}\\)?cmd(?:\.exe)?)[\"']?(?:[ \t]+/[a-z](?::\w{1,10})?)*[ \t]*/[ckr][ \t]*")
_SHELL_RE = re.compile(r"\^.?|\"[^\"]*\"?|[<>]&?|&&?|\|\|?")
_FIRST_WORD_RE = re.compile(r"[\s(@]*(rem\b|::|echo\b)", re.IGNORECASE)


def only_said(line: str) -> list[tuple[int, int]]:
    """The parts (from, to) of a line for cmd.exe that it does not run: a
    remark, which goes on to the line's end, and what is echoed to the screen
    alone. What goes into a file or into another program may well be run."""
    begin = to_cmd.end() if (to_cmd := _TO_CMD_RE.match(line)) else 0
    if line[begin : begin + 1] == '"' and line.rstrip().endswith('"') and line.count('"', begin) % 2 == 0 and _FIRST_WORD_RE.match(line, begin + 1):
        begin += 1  # the marks around all of it are cmd's own
    parts: list[tuple[int, int]] = []
    first = _FIRST_WORD_RE.match(line, begin)
    kept = False  # what is echoed
    for sign in (*_SHELL_RE.finditer(line, begin), None):
        what, at = (sign.group(), sign.start()) if sign else ("", len(line))
        if what[:1] in ("^", '"'):
            continue
        if first and first[1].lower() != "echo":
            return [*parts, (begin, len(line))]
        if what[:1] in ("<", ">"):
            kept = True
            continue
        if first and not kept and what != "|":
            parts.append((begin, at))
        begin = at + len(what)
        first, kept = _FIRST_WORD_RE.match(line, begin), False
    return parts


def commands_in(text: str) -> list[Command]:
    """The lines of a printable text that are commands, each by the gravest
    of what it does."""
    lines: dict[int, Command] = {}
    said: dict[int, list[tuple[int, int]]] = {}  # by the line's begin, in order
    plain = _GAP_RE.sub(" ", text.lower())
    breaks: list[int] = []  # where lines end
    for severity, what, attack, words, rule in _COMPILED:
        if not any(word in plain for word in words):
            continue
        begin = stop = -1  # of the line that the last hit was in
        for hit in rule.finditer(text):
            if not begin <= hit.start() <= hit.end() <= stop:
                breaks = breaks or [end.start() for end in _LINE_END_RE.finditer(text)] or [len(text)]
                before = bisect_left(breaks, hit.start())
                begin = breaks[before - 1] + 1 if before else 0
                after = bisect_left(breaks, hit.end())
                stop = breaks[after] if after < len(breaks) else len(text)
            if begin in lines:
                continue
            if begin not in said:
                said[begin] = only_said(text[begin : min(stop, begin + _MOST_TEXT)])
            before = bisect_right(said[begin], (hit.start() - begin, _MOST_TEXT + 1)) - 1
            if before >= 0 and hit.start() - begin < said[begin][before][1]:
                continue
            first = max(begin, hit.start() - _MOST_BEFORE)
            line = text[first : min(stop, hit.start() + _MOST_TEXT)].strip()
            if not _NO_COMMAND_RE.search(line):
                lines[begin] = Command(severity, what, attack, ("…" if first > begin else "") + line)
    return [lines[at] for at in sorted(lines)]


def acts_in(line: str) -> list[tuple[str, str]]:
    """(name of the rule, technique) of everything that a command line does."""
    plain, said, found = _GAP_RE.sub(" ", line.lower()), None, []
    for _severity, what, attack, words, rule in _COMPILED:
        if what in _ACTS and any(word in plain for word in words):
            said = only_said(line) if said is None else said
            if any(not any(begin <= hit.start() < end for begin, end in said) for hit in islice(rule.finditer(line), 20)):
                found.append((what, attack))
    return found


def besides(line: str, what: str, attack: str) -> tuple[str, list[tuple[str, str]]]:
    """What a line does besides ``what``: in words (", also switches off
    recovery") for the same technique, by rule and technique for others."""
    others = [act for act in acts_in(line) if act[0] != what] if what in _ACTS else []
    alike = [DOES[name] for name, technique in others if technique == attack]
    return f", also {' and '.join(alike)}" if alike else "", [act for act in others if act[1] != attack]


_RUN_RE = re.compile(rb"[\x20-\x7e\t\r\n]{8,}")
_WIDE_RUN_RE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\0){8,}")
_REQUEST_RE = re.compile(rb"[A-Z]{3,8} /\S* HTTP/1")
_MORE = {1: re.compile(rb"[\x20-\x7e\t\r\n]+"), 2: re.compile(rb"(?:[\x20-\x7e\t\r\n]\0)+")}  # by the bytes of a character


CLOSED, NARROW, WIDE = 0, 1, 2  # a command ends in its packet; it runs on to the end, as ASCII, as UTF-16


def commands_in_payload(payload: bytes) -> list[tuple[Command, int]]:
    """The commands in a packet's payload, as ASCII or UTF-16 text and in the
    address of a web request; and whether each runs on to the payload's end."""
    found: list[tuple[Command, int]] = []
    plain = payload.lower()
    if b"\0" in plain:
        plain = plain.replace(b"\0", b"")  # UTF-16 as ASCII
    for word in _WORDS:
        if word in plain:
            break
    else:
        return found if not _REQUEST_RE.match(payload) else _in_address(payload)
    for runs, step in ((_RUN_RE, NARROW), (_WIDE_RUN_RE, WIDE)):
        for run in runs.finditer(payload):
            text, left = run.group()[::step].decode("ascii"), payload[run.end():]
            to_the_end = not left or step == WIDE and len(left) == 1 and 0x20 <= left[0] < 0x7F  # half of a character
            found += [(item, step if to_the_end and text.rstrip().endswith(item.text.lstrip("…")) else CLOSED) for item in commands_in(text)]
    if _REQUEST_RE.match(payload):
        known = {item.text for item, _open in found}
        found += [(item, CLOSED) for item, _open in _in_address(payload) if item.text not in known]
    return found


def _in_address(payload: bytes) -> list[tuple[Command, int]]:
    asked = payload.split(b"\r\n", 1)[0]
    if b"%20" not in asked and b"+" not in asked:
        return []
    return [(item, CLOSED) for item in commands_in(unquote_plus(asked.decode("latin-1")))]


# PowerShell takes any beginning of -EncodedCommand (-e, -en, -enc ...) and -ec.
_ENCODED_RE = re.compile(r"(?:^|\s)[-/]([A-Za-z]{1,14})\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})")


def decoded_command(text: str) -> str:
    """The script behind a ``powershell -EncodedCommand <base64>`` argument
    (UTF-16LE in Base64), or "" when ``text`` carries none. One that was cut
    short decodes as far as it goes, ending in "…"."""
    for option, code in _ENCODED_RE.findall(text or ""):
        if not "encodedcommand".startswith(option.lower()) and option.lower() != "ec":
            continue
        whole, bare = len(code) % 4 == 0, code.rstrip("=")
        raw = base64.b64decode(code if whole else bare[: len(bare) // 4 * 4])
        raw = raw[: len(raw) // 2 * 2]
        if raw and raw[1::2].count(0) >= 0.8 * (len(raw) // 2):  # UTF-16LE text
            script = raw.decode("utf-16-le", errors="replace").strip()
            if script and sum(ch.isprintable() or ch in "\r\n\t" for ch in script) >= 0.9 * len(script):
                return script if whole else script + "…"
    return ""


@dataclass
class CommandLine:
    severity: str
    what: str
    attack: str
    text: str
    src: str
    dst: str
    protocol: str
    src_port: int
    dst_port: int
    packet: int
    ts: Optional[float]
    times: int = 1
    decoded: str = ""
    port: int = 0  # the server's, where the capture shows who opened the connection

    @property
    def service(self) -> str:
        """The port it went over: else the lower one is the server's."""
        return f"{self.protocol}/{self.port or min(self.src_port, self.dst_port) or max(self.src_port, self.dst_port)}"


@dataclass
class CommandLineSummary:
    path: Path
    commands: list[CommandLine] = field(default_factory=list)
    detections: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


_MOST_COMMANDS = 5000
_MOST_SHOWN = 200
_MOST_SERVERS = 200_000


def _goes_on(data: bytes, form: int) -> tuple[str, bytes]:
    """The rest of a line that began in the packet before, and what stands behind it."""
    more = _MORE[form].match(data)
    text = more.group()[::form].decode("ascii") if more else ""
    line = _LINE_END_RE.split(text, maxsplit=1)[0]
    return line, data[form * len(line):]


@memoize_analysis
def analyze_command_lines(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None,
) -> CommandLineSummary:
    """Every command line in a TCP or UDP payload of the capture."""
    summary = CommandLineSummary(path)
    known: dict[tuple[str, str, str], CommandLine] = {}
    # A command that a packet's end cuts, the sequence number it goes on at, and how it is written.
    running: dict[tuple[str, str, int, int], tuple[CommandLine, int, int, bytes]] = {}
    servers: set[tuple[str, int]] = set()  # that a connection was opened to
    omitted = 0
    segments = WholeSegments(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True))
    try:
        for pkt in segments:
            sent = transport_of(pkt)
            if sent is None:
                continue
            is_tcp, src, dst, sport, dport, seq, flags, payload, _lost = sent
            if is_tcp and flags & 0x02 and len(servers) < _MOST_SERVERS:
                servers.add((src, sport) if flags & 0x10 else (dst, dport))
            if not payload:
                continue
            flow = (src, dst, sport, dport)
            if is_tcp and flow in running:
                command, expected, form, half = running[flow]
                if seq == expected:
                    line, rest = _goes_on(half + payload, form)
                    command.text += line
                    if len(rest) < form and len(command.text) < _MOST_TEXT:
                        running[flow] = (command, (seq + len(payload)) & 0xFFFFFFFF, form, rest)
                        continue
                    del running[flow]
                    payload = rest
                elif (seq - expected) & 0x80000000 == 0:
                    del running[flow]  # what follows was not captured
            if payload[:1] in (b"\x14", b"\x15", b"\x16", b"\x17") and payload[1:2] == b"\x03":
                continue  # TLS
            for item, goes_on in commands_in_payload(payload):
                line_key = (item.text, src, dst)
                if line_key in known:
                    known[line_key].times += 1
                    continue
                if len(known) >= _MOST_COMMANDS:
                    omitted += 1
                    continue
                command = known[line_key] = CommandLine(
                    *item, src=src, dst=dst, protocol="TCP" if is_tcp else "UDP", src_port=sport, dst_port=dport,
                    packet=frame_number(pkt, segments.position), ts=time_of(pkt),
                    port=dport if (dst, dport) in servers else sport if (src, sport) in servers else 0)
                if goes_on and is_tcp:
                    end = (seq + len(sent[7])) & 0xFFFFFFFF
                    running[flow] = (command, end, goes_on, payload[len(payload) - 1 :] if goes_on == WIDE and payload[-1] else b"")
    except Exception as exc:
        summary.errors.append(f"Error reading capture: {type(exc).__name__}: {exc}")
    if omitted:
        summary.errors.append(f"{plural(omitted, 'command line')} beyond the first {_MOST_COMMANDS:,} not listed")
    summary.commands = list(known.values())
    for command in summary.commands:
        command.decoded = decoded_command(command.text)
    summary.detections = command_findings(summary.commands)
    return summary


def command_text(command: CommandLine) -> str:
    """A command as a finding names it: with what it decodes to."""
    return " ".join(command.text.split()) + (f" [decoded: {' '.join(command.decoded.split())}]" if command.decoded else "")


def command_findings(commands: list[CommandLine]) -> list[dict[str, Any]]:
    """One finding for each kind of command and pair of hosts."""
    groups: dict[tuple[str, str, str, str, str], list[CommandLine]] = {}
    for command in commands:
        groups.setdefault((command.severity, command.what, command.attack, command.src, command.dst), []).append(command)
        for what, attack in besides(f"{command.text}\n{command.decoded}", command.what, command.attack)[1]:
            groups.setdefault(("high", what, attack, command.src, command.dst), []).append(command)
    findings = []
    for (severity, what, attack, src, dst), told in groups.items():
        more = f"; +{len(told) - 1} more" if len(told) > 1 else ""
        findings.append({
            "severity": severity,
            "summary": what,
            "details": f"{told[0].service}{besides(f'{told[0].text} {told[0].decoded}', what, attack)[0]}: {command_text(told[0])}{more}",
            "source": "Commands",
            "src": src,
            "dst": dst,
            "ts": told[0].ts,
            "attack": attack,
            "evidence": [f"packet {command.packet:,}: {command_text(command)}" for command in told[:_MOST_SHOWN]],
        })
    return findings
