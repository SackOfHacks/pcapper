"""What log messages say: their headers (RFC 5424, RFC 3164 and what Cisco makes
of it), and the sayings of common programs, each by its whole form. A word such
as "failed" proves nothing; "Failed password for root from 10.0.0.5 port 4711"
is what sshd writes when it has refused a password."""

from __future__ import annotations

import re
from typing import NamedTuple, Optional

LEVELS = ("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug")
FACILITIES = (
    "kernel", "user", "mail", "daemon", "auth", "syslog", "printer", "news", "uucp", "clock", "authpriv", "ftp", "ntp", "audit", "alert", "clock 2",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
)

_PRIORITY = re.compile(r"<(\d{1,3})>")
_RFC5424 = re.compile(r"1 (\S{1,40}) (\S{1,255}) (\S{1,48}) (\S{1,128}) (\S{1,32}) ?(.*)", re.S)
_DATA = re.compile(r'(?:-|(?:\[(?:[^\]\\"]|\\.|"(?:[^"\\]|\\.)*")*\])+)(?: |$)', re.S)  # the fields of RFC 5424 in brackets
_RFC3164 = re.compile(
    r"([A-Z][a-z]{2} [ \d]\d (?:\d{4} )?\d\d:\d\d:\d\d(?:\.\d{1,9})?|\d{4}-\d\d-\d\dT[\d:.]{8,18}(?:Z|[+-]\d\d:?\d\d)?)[: ] ?"
    r"(?:(\S{1,255}) )?(.*)", re.S)
_CITRIX = re.compile(r" ?([\d/]{10}:\d\d:\d\d:\d\d) (?:[A-Z]{3,5} )?(\S{1,64}) (\S{1,20}) : (.*)", re.S)
_TAG = re.compile(r"([\w./@-]{1,48})(?:\[([^\]\s]{1,16})\])?: ?(.*)", re.S)
_CODE = re.compile(r"%([A-Z][A-Z0-9_]{1,30}-(?:[A-Z0-9_]{1,30}-)?[0-7]-\w{1,48}): ?")  # %SYS-5-CONFIG_I, %ASA-6-302013
_CISCO = re.compile(
    r"(?:\d{1,10}: ){0,2}(?:([\w.-]{1,64}): )?(?:\d{1,10}: )?(?:[*.]?([A-Z][a-z]{2} [ \d]\d [\d:. ]{8,20})(?: [A-Z]{3,5})?: )?(?=%[A-Z])")


class LogLine(NamedTuple):
    level: Optional[int]  # 0 is the worst
    facility: str
    logged: str  # the time by the sender's clock
    host: str
    program: str
    text: str
    formal: bool  # whether the header is one of a known form, not just a number in front


def read(text: str) -> LogLine:
    level, facility = None, ""
    given = _PRIORITY.match(text)
    if given and int(given[1]) <= 191:
        level, facility = int(given[1]) % 8, FACILITIES[int(given[1]) // 8]
        text = text[given.end():]
    said = _RFC5424.match(text) if level is not None else None
    if said:
        logged, host, program, _process, _kind, rest = said.groups()
        data = _DATA.match(rest)
        return LogLine(level, facility, "" if logged == "-" else logged, "" if host == "-" else host, "" if program == "-" else program,
                       (rest[data.end():] if data else rest).lstrip("\ufeff"), True)
    said = _CITRIX.match(text)
    if said:
        return LogLine(level, facility, said[1], said[2], said[3], said[4].strip(), True)
    said = _RFC3164.match(text)
    logged, host, rest, formal = "", "", text, bool(said)
    if said:
        logged, host, rest = said[1], said[2] or "", said[3]
        if host.endswith(":") or "[" in host or host.startswith("%"):  # no name was given, this is the program already
            host, rest = "", f"{host} {rest}"
    cisco = _CISCO.match(rest)
    if cisco:
        host, logged, rest = host or cisco[1] or "", logged or (cisco[2] or "").strip(), rest[cisco.end():]
    code = _CODE.match(rest)
    if code:
        return LogLine(level, facility, logged, host, code[1], rest, True)
    tag = _TAG.match(rest) if said else None
    if tag:
        return LogLine(level, facility, logged, host, tag[1], tag[3], True)
    return LogLine(level, facility, logged, host, "", rest.strip(), formal)


class Saying(NamedTuple):
    what: str  # "logon refused", "logon accepted", "command", "configured", "account", "service", "log cleared", "blocked"
    user: str = ""
    source: str = ""  # where the user, or the traffic, comes from
    way: str = ""  # of a logon, the program or the protocol
    detail: str = ""
    outcome: str = ""
    target: str = ""  # of blocked traffic
    times: int = 1


_ADDRESS = r"[0-9A-Fa-f:.]{3,45}"
# Whoever tries to log on chooses the name in the message, "x from 10.9.9.9 port 1" for instance: sshd's own words are the last ones.
_BY_SSHD = rf"(?P<user>.{{0,200}}) from (?P<source>{_ADDRESS}) port \d+(?: ssh\d?)?(?:: .{{0,200}})?$"
_FIREWALL = r"%(?:ASA|PIX|FTD)-\d-"
_NAMED = r"for user \"(?P<user>[^\"]{0,64})\""
_IOS_LOGIN = r"\[user: (?P<user>[^\]]{0,64})\] \[Source: (?P<source>[^\]\s]{1,45})\](?: \[localport: (?P<port>\d+)\])?"
_SAYINGS = tuple((what, re.compile(form, re.S)) for what, form in (
    ("logon refused", rf"^Failed (?P<ssh>[\w/-]{{1,40}}) for (?:(?:invalid|illegal) user )?{_BY_SSHD}"),
    ("logon accepted", rf"^Accepted (?P<ssh>[\w/-]{{1,40}}) for {_BY_SSHD}"),
    ("logon refused", rf"^%SEC_LOGIN-\d-LOGIN_FAILED: Login failed {_IOS_LOGIN}(?: \[Reason: (?P<detail>[^\]]{{0,80}}))?"),
    ("logon accepted", rf"^%SEC_LOGIN-\d-LOGIN_SUCCESS: Login Success {_IOS_LOGIN}"),
    ("logon refused", rf"^{_FIREWALL}605004: Login denied from (?P<source>{_ADDRESS})/\S{{1,16}} to \S{{1,120}}/(?P<way>\S{{1,16}}) {_NAMED}"),
    ("logon accepted", rf"^{_FIREWALL}605005: Login permitted from (?P<source>{_ADDRESS})/\S{{1,16}} to \S{{1,120}}/(?P<way>\S{{1,16}}) {_NAMED}"),
    ("logon refused", rf"^(?:[\w,]{{1,60}} )?login failure for user (?P<user>.{{0,64}}) from (?P<source>{_ADDRESS}) via (?P<way>[\w-]{{1,20}})$"),
    ("logon accepted", rf"^(?:[\w,]{{1,60}} )?user (?P<user>.{{1,64}}) logged in from (?P<source>{_ADDRESS}) via (?P<way>[\w-]{{1,20}})$"),
    ("command", r"^(?:default )?(?:UI|GUI|CLI|API) CMD_EXECUTED \d+ (?:\d+ )?: {1,2}User (?P<user>\S{1,64}) - (?:Remote_ip|Client_ip) "
                r"(?P<source>\S{1,45}) - (?:ADM_User \S{1,64} - )?Command \"(?P<detail>.{0,400}?)\" - Status \"(?P<outcome>[^\"]{0,80})"),
    ("command", rf"^{_FIREWALL}111008: User '(?P<user>[^']{{0,64}})' executed the '(?P<detail>.{{0,400}}?)' command"),
    ("command", r"^%PARSER-\d-CFGLOG_LOGGEDCMD: User:(?P<user>\S{1,64}) +logged command:(?P<detail>.{1,400})"),
    ("command", r"^UI_CMDLINE_READ_LINE: User '(?P<user>[^']{0,64})', command '(?P<detail>.{0,400}?)'"),
    ("configured", r"^%SYS-5-CONFIG_I: Configured from (?P<detail>\S{1,64}) by (?P<user>\S{1,64})(?: on \S{1,20} \((?P<source>[^)]{1,45})\))?"),
    ("account", r"^new user: name=(?P<user>[^,]{1,64}), UID=(?P<detail>\d{1,10})"),
))
_SUDO = re.compile(
    r"^ *(?P<user>\S{1,64}) : (?P<why>[^;=]{0,80} ; )?(?:TTY=\S{1,40} ; )PWD=[^;]{1,200} ; USER=(?P<as>\S{1,64}) ; "
    r"COMMAND=(?P<detail>.{1,400})", re.S)
_PAM = re.compile(r"^pam_\w{1,20}\((?P<way>[\w.-]{1,40}):auth\): authentication failure; (?P<rest>.{0,300})", re.S)
_REPEATED = re.compile(r"^message repeated (\d{1,6}) times?: \[ ?(.*?)\]?$", re.S)
_IPTABLES = re.compile(
    r"^(?:\[ *[\d.]{1,20}\] ?)?(?P<rule>.{0,64}?)IN=\S{0,20} OUT=\S{0,20} .{0,160}?"
    r"SRC=(?P<source>\S{3,45}) DST=(?P<target>\S{3,45}) (?P<rest>.{0,300})", re.S)
_REFUSING = re.compile(r"block|drop|deny|denied|reject", re.I)
_ACL = tuple(re.compile(form) for form in (
    rf"%SEC-6-IPACCESSLOGD?P: list \S{{1,64}} denied (?P<proto>\w{{1,10}}) (?P<source>{_ADDRESS})(?:\(\d+\))? .{{0,60}}?-> (?P<target>{_ADDRESS})"
    r"(?:\((?P<port>\d+)\))?",
    rf"{_FIREWALL}106023: Deny (?P<proto>\w{{1,10}}) src [^:]{{1,64}}:(?P<source>{_ADDRESS})(?:/\d+)? .{{0,60}}?"
    rf"dst [^:]{{1,64}}:(?P<target>{_ADDRESS})(?:/(?P<port>\d+))?",
    rf"{_FIREWALL}106001: Inbound (?P<proto>TCP) connection denied from (?P<source>{_ADDRESS})/\d+ to (?P<target>{_ADDRESS})/(?P<port>\d+)",
))
_PORTS = {"22": "SSH", "23": "Telnet", "80": "HTTP", "443": "HTTPS"}
_WINDOWS = {  # event -> (the log it belongs to, what it means)
    "1102": ("Security", "log cleared"), "104": ("System", "log cleared"), "4720": ("Security", "account"), "7045": ("System", "service"),
    "4697": ("Security", "service"), "4625": ("Security", "logon refused"), "4624": ("Security", "logon accepted"),
}


def _field(text: str, name: str) -> list[str]:
    """The values behind "Account Name:" and its like in the text of a Windows event."""
    return [value for value in re.findall(rf"{name}:[ \t]{{0,8}}([^\t\r\n]{{0,80}}?)(?=  |\t|\r|\n|$)", text) if value.strip() not in ("", "-")]


def _windows(line: LogLine) -> Optional[Saying]:
    """An event as Snare sends it: MSWinEventLog, criticality, log, counter, time, event, source, user, ... and its text, between tabs."""
    fields = line.text.split("\t")
    if fields[0] != "MSWinEventLog" or len(fields) < 11:
        return None
    log, number, account, text = fields[2], fields[5], fields[7], " ".join(fields[11:])
    where, what = _WINDOWS.get(number, ("", ""))
    if not what or log != where:
        return None
    if what.startswith("logon"):
        names = _field(text, "Account Name")
        source = (_field(text, "Source Network Address") or [""])[0]
        return Saying(what, names[-1] if names else account, source, "Windows") if source else None
    return Saying(what, account, detail=(_field(text, "Account Name")[-1:] or _field(text, "Service Name")[:1] or [log])[0])


def meaning(line: LogLine) -> Optional[Saying]:
    """What a message proves about its device, None for every other one."""
    text, times = line.text, 1
    repeated = _REPEATED.match(text)
    if repeated:
        times, text = int(repeated[1]), repeated[2]
    if text.startswith("MSWinEventLog"):
        return _windows(line)
    if line.program == "sudo" and (said := _SUDO.match(text)):
        why = (said["why"] or "").strip(" ;")
        return Saying("command", said["user"], way="sudo", detail=f"as {said['as']}: {said['detail'].strip()}", times=times,
                      outcome=f"refused: {why}" if why else "allowed")
    if (said := _PAM.match(text)) and said["way"] != "sshd":  # sshd says it itself
        told = dict(reversed(re.findall(r"(\w{1,10})=(\S{0,64})", said["rest"])))  # the first of each: the name of the user comes last
        return Saying("logon refused", told.get("user", ""), told.get("rhost", ""), said["way"], times=times)
    if "DST=" in text and (said := _IPTABLES.match(text)):
        told = dict(re.findall(r"(PROTO|DPT)=(\S{1,10})", said["rest"]))
        service = f"{told.get('PROTO', '')} {told.get('DPT', '')}".strip()
        if not _REFUSING.search(said["rule"]):  # the words that the administrator gave the rule
            return None
        return Saying("blocked", source=said["source"], target=said["target"], way=service, times=times)
    if text.startswith("%"):
        for form in _ACL:
            if said := form.match(text):
                port = said["port"] or ""
                return Saying("blocked", source=said["source"], target=said["target"], way=f"{said['proto'].upper()} {port}".strip(), times=times)
    for what, form in _SAYINGS:
        said = form.search(text)
        if said:
            told = {key: (value or "").strip() for key, value in said.groupdict().items()}
            port, how = told.pop("port", ""), told.pop("ssh", "")
            if how or port:
                told["way"] = f"SSH ({how})" if how else _PORTS.get(port, f"port {port}")
            return Saying(what, **told, times=times)
    return None
