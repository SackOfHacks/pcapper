"""Attacks that show themselves in an HTTP request, and who sent it.

One set of rules for ``--http`` and ``--webrequests``. A rule matches text the
attack cannot do without -- a UNION SELECT in a parameter, a shell function in
a header -- after undoing the percent-encoding twice (the second layer is how
filters are passed). Words that ordinary sites use as well (``?c=``, ``exec``,
``token``) prove nothing and are not rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional
from urllib.parse import unquote_plus

from .utils import form_fields

# Of a form or an XML document; an upload's bytes are not read for attacks.
_MAX_BODY = 65536
_SHOWN = 70

# Every part of a gap can be read in one way only: a comment that may hold another one's end took for ever.
_GAP = r"(?:\s|[()]|/\*(?:[^*]|\*(?!/)){0,200}\*/)+"
# As a shell takes them, in small letters; words of a language need their argument
# ("Greatest Hits | CD Remix" is a title).
_COMMANDS = (
    r"(?:cat(?=\s+\S*[/.$*])|cd(?=\s+[/.~$-])|sleep(?=\s+\d)|id(?=\s*(?:$|[;|&`)]))|uname|wget|curl|nc|netcat|bash|sh|ksh|chmod|rm|busybox"
    r"|ls|tftp|telnetd|perl|python\d?|ifconfig"
    r"|(?i:whoami|ping|echo|ipconfig|nslookup|certutil(?:\.exe)?|powershell(?:\.exe)?|cmd(?:\.exe)?))"
)
_SYSTEM_FILE = (
    r"(?:/etc/(?:passwd|shadow|hosts|group)\b|/proc/(?:self|version|\d+)/?|\bwin\.ini\b|\bboot\.ini\b|/windows/system32/"
    r"|\\windows\\system32\\|\bweb\.config\b|\bwp-config\.php\b|/\.ssh/|/\.git/)"
)


@dataclass(frozen=True)
class WebAttack:
    what: str
    text: str  # the piece of the request that shows it


# A run of blanks has become a single one when a rule looks, except in a body.
# (what, where it is looked for, pattern). "path" is the decoded path, "value" a
# decoded parameter, form field or cookie, "head" a header, "body" the body.
_RULES: tuple[tuple[str, tuple[str, ...], "re.Pattern[str]"], ...] = (
    ("SQL injection", ("path", "value"), re.compile(
        rf"\bunion\b{_GAP}(?:all\b{_GAP})?select\b"
        r"|['\")]\s?(?:or|and|\|\|)\s?[('\"]*\s?([\w%]{1,200})['\"]?\s?(?:=|like)\s?['\"(]*\s?\1(?![\w%])"
        r"|\b(?:or|and)\s+(\d+)\s*=\s*\2\b"
        r"|\binformation_schema\b|\bxp_cmdshell\b"
        r"|\b(?:pg_)?sleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s*['\"]"
        r"|\b(?:extractvalue|updatexml)\s*\("
        r"|\border\s+by\s+\d+\s*(?:--|#)"
        r"|['\")]\s*;\s*(?:drop|insert|update|delete|exec|shutdown)\s", re.IGNORECASE | re.DOTALL)),
    ("Path traversal", ("path", "value"), re.compile(
        # From the first ".." on: where that leads nowhere, the next one doesn't either.
        rf"^(?:(?!\.\.[\\/]).)*(?P<shown>\.\.(?=[\\/]).*?{_SYSTEM_FILE})|^(?:file://)?/etc/(?:passwd|shadow)\b|^/proc/self/", re.IGNORECASE | re.DOTALL)),
    # In the path itself a browser resolves "..", so whoever sends it built the request.
    ("Path traversal", ("path",), re.compile(r"(?:\.\.;?[\\/]+){2,}|/\.\.;/")),
    ("Shellshock (CVE-2014-6271)", ("head", "value"), re.compile(r"^\s*\(\)\s*\{")),
    ("Log4Shell (CVE-2021-44228)", ("path", "value", "head", "body"), re.compile(
        r"\$\{jndi:(?:ldaps?|rmi|dns|iiop|nis|nds|corba|https?):", re.IGNORECASE)),
    ("Spring4Shell (CVE-2022-22965)", ("path", "value", "name"), re.compile(r"class\.module\.classLoader", re.IGNORECASE)),
    ("OGNL injection", ("path", "value", "head"), re.compile(
        r"[%$]\{\s?\(?\s?#|#_memberAccess\b|@ognl\.OgnlContext|@java\.lang\.Runtime@")),
    ("Command injection", ("path", "value", "name"), re.compile(
        rf"(?:[;|`\n]|&&|\$\()\s*(?:(?:/usr)?/s?bin/)?{_COMMANDS}(?=\s|$|[;|`)]|\$\{{?IFS)|(?:cat|{_COMMANDS})?\$\{{?IFS\b")),
    ("Command injection", ("head",), re.compile(
        rf"(?:`|\$\(|&&)\s*(?:(?:/usr)?/s?bin/)?{_COMMANDS}(?=\s|$|[;|`)]|\$\{{?IFS)")),
    ("PHP code injection", ("path", "value", "query"), re.compile(
        r"php://(?:input|filter)|expect://|\b(?:auto_prepend_file|allow_url_include)\s*=|/eval-stdin\.php\b"
        r"|invokefunction\b.{0,2000}call_user_func|<\?php\b", re.IGNORECASE | re.DOTALL)),
    ("XML external entity", ("body",), re.compile(r"<!ENTITY\s+(?:%\s+)?\S+\s+(?:SYSTEM|PUBLIC)\s+[\"']", re.IGNORECASE)),
    ("Request forgery (SSRF)", ("value",), re.compile(
        r"^(?:https?://169\.254\.169\.254\b|https?://metadata\.google\.internal\b|gopher://|dict://)", re.IGNORECASE)),
    ("Cross-site scripting", ("path", "query value"), re.compile(
        # From the first tag behind each ">" on: a tag inside it would only find the same.
        r"<script[\s>/]|(?:^|>)(?=(?P<before>[^<>]*(?:<(?!\w)[^<>]*)*))(?P=before)"
        r"(?P<shown><\w[^>]*\son(?:error|load|mouseover|focus|click|toggle)\s?=)", re.IGNORECASE)),
)
# A command that is a parameter's whole value: nobody but a web shell runs it.
_SHELL_PARAMETERS = frozenset({"cmd", "command", "exec", "execute", "shell", "c", "run"})
_SHELL_COMMAND_RE = re.compile(
    r"(?:whoami|id|uname(?:\s+-\w+)?|hostname|pwd|ls(?:\s.*)?|dir(?:\s.*)?|ipconfig(?:\s.*)?|ifconfig(?:\s.*)?|systeminfo"
    r"|tasklist(?:\s.*)?|netstat(?:\s.*)?|ps(?:\s-?\w+)?|net\s+(?:user|group|view|localgroup)\b.*|cat\s+/.*"
    r"|(?:wget|curl)\s.*http.*|cmd(?:\.exe)?\s+/c\s.*|powershell(?:\.exe)?\s+-.*)", re.IGNORECASE | re.DOTALL)

# Lookups nested to hide the word, as in ${${lower:j}ndi:...}.
_LOWER_RE = re.compile(r"\$\{(?:lower|upper):([^${}]*)\}", re.IGNORECASE)
_DEFAULT_RE = re.compile(r"\$\{[^${}]*:-([^${}]*)\}")
# Without one of these there is nothing for a rule to find.
_HINT_RE = re.compile(
    r"['\"`|;<>${}()\\%+]|\.\.|/etc/|/proc/|/\*|://|\bunion\b|\b(?:or|and)\s+\d|\.classloader|eval-stdin|invokefunction|_schema",
    re.IGNORECASE,
)


_BLANKS_RE = re.compile(r"\s{2,}")


def _one_blank(text: str) -> str:
    """Runs of blanks as one: a rule neither misses an attack behind many of
    them, nor tries every way to share them out."""
    return _BLANKS_RE.sub(lambda run: "\n" if "\n" in run[0] else " ", text)


def _decoded(text: str) -> str:
    for _ in range(2):
        if "%" not in text and "+" not in text:
            break
        text = unquote_plus(text, errors="replace")
    if "${" in text:
        for _ in range(4):
            text = _DEFAULT_RE.sub(r"\1", _LOWER_RE.sub(r"\1", text))
    return text


def _shown(text: str, start: int, end: int) -> str:
    begin = max(0, min(start, end - _SHOWN))
    piece = " ".join(text[begin : begin + _SHOWN].split())
    return ("…" if begin else "") + piece + ("…" if len(text) > begin + _SHOWN else "")


def attacks_in(
    method: str, uri: str, headers: Mapping[str, str], params: Iterable[tuple[str, str]] = (), body: str = "",
) -> list[WebAttack]:
    """The attacks a request holds, each kind once."""
    path, _, query = uri.partition("?")
    form = "urlencoded" in headers.get("content-type", "").lower()
    fields: list[tuple[str, str]] = []
    if form and body:
        fields = form_fields(body[:_MAX_BODY], blank=True)
    query_values = list(params)
    places: list[tuple[str, str]] = []
    if _HINT_RE.search(path):
        places.append(("path", path))
    if query:
        places.append(("query", query))
    places += [("query value", value) for _name, value in query_values]
    places += [("value", value) for _name, value in query_values + fields]
    places += [("name", name) for name, _value in query_values + fields]
    for name, value in headers.items():
        places.append(("head", value))
        if name == "cookie":
            places += [("value", part.partition("=")[2]) for part in value.split(";")]
    if body and not form and "multipart" not in headers.get("content-type", ""):
        places.append(("body", body[:_MAX_BODY]))
    found: dict[str, WebAttack] = {}
    for where, raw in places:
        if not raw or not _HINT_RE.search(raw):
            continue
        text = raw if where in ("head", "body") and "%" not in raw and "${" not in raw else _decoded(raw)
        if where != "body":
            text = _one_blank(text)
        for what, looked_for, pattern in _RULES:
            if where in looked_for and what not in found:
                match = pattern.search(text)
                if match is not None:
                    begin, end = match.span("shown") if "shown" in pattern.groupindex and match["shown"] else match.span()
                    found[what] = WebAttack(what, _shown(text, begin, end))
    for name, value in query_values + fields:
        if name.lower() in _SHELL_PARAMETERS and _SHELL_COMMAND_RE.fullmatch(_decoded(value).strip()):
            found["Web shell command"] = WebAttack("Web shell command", f"{name}={_shown(value, 0, len(value))}")
            break
    return list(found.values())


# Scanners and attack tools, by the name their default User-Agent holds. Each
# can be told to send another; a match is proof, its absence is not.
_TOOLS = {
    "sqlmap": "sqlmap", "nikto": "Nikto", "nmap scripting engine": "Nmap", "nmap": "Nmap", "acunetix": "Acunetix",
    "masscan": "masscan", "zgrab": "zgrab", "havij": "Havij", "wpscan": "WPScan", "dirbuster": "DirBuster",
    "gobuster": "gobuster", "feroxbuster": "feroxbuster", "fuzz faster u fool": "ffuf", "whatweb/": "WhatWeb",
    "mozilla/4.0 (hydra)": "Hydra",
}
# Programs that a script or an operator uses to fetch something.
_CLIENTS = (
    ("powershell/", "PowerShell"), ("certutil url agent", "certutil"), ("microsoft bits/", "BITS"), ("curl/", "curl"),
    ("wget/", "Wget"), ("python-requests/", "Python"), ("python-urllib", "Python"), ("go-http-client/", "a Go program"),
)
# What Windows itself fetches with when somebody opens \\host@80\share, or a program there.
_WINDOWS_WEBDAV = re.compile(r"Microsoft-WebDAV-MiniRedir/\d+(?:\.\d+)+$")


# Services whose answer is the public address of whoever asks: seen giving it
# in captures. A program asks them to learn where it runs.
_ADDRESS_SERVICES = frozenset({
    "api.ipify.org", "checkip.dyndns.com", "checkip.dyndns.org", "icanhazip.com", "ip-addr.es", "ip-adress.com", "ip.tyk.nu",
    "ipinfo.io", "myexternalip.com", "myip.dnsomatic.com", "wtfismyip.com",
})


def asks_own_address(host: str) -> bool:
    """Whether ``host`` is a service that tells who asks its public address."""
    name = host.strip(".").lower()
    return (name[4:] if name.startswith("www.") else name) in _ADDRESS_SERVICES


def scanner_of(user_agent: str) -> Optional[str]:
    """The scanner or attack tool a User-Agent names."""
    text = user_agent.lower()
    return next((name for mark, name in _TOOLS.items() if mark in text), None)


def client_of(user_agent: str) -> Optional[str]:
    """The command-line or script client a User-Agent names."""
    text = user_agent.lower()
    return next((name for mark, name in _CLIENTS if mark in text), None)


def opens_shares(user_agent: str) -> bool:
    """Whether it is Windows, which opens a web server's folder like a share."""
    return _WINDOWS_WEBDAV.match(user_agent) is not None
