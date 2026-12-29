"""Active Directory (``--domain``): the domains of a capture and who controls
them, the accounts at work with where and how they logged on, the computers,
and what was fetched from the controllers.

Nothing is read twice: the reports on Kerberos, LDAP, NTLM, NetBIOS, RPC, SMB
and DNS each know a part, and what is wrong with it is told there."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .coloring import severity_rank
from .dns import analyze_dns
from .dnsqueries import analyze_dns_queries
from .findings import read, told_elsewhere
from .hostname import analyze_hostname, names_by_address
from .kerberos import analyze_kerberos
from .ldap import analyze_ldap
from .logon_tokens import analyze_logon_tokens
from .netbios import analyze_netbios
from .ntlm import analyze_ntlm
from .pcap_cache import PcapMeta
from .rpc import analyze_rpc
from .smb import analyze_smb
from .utils import ip_object, is_unicast_host_ip, memoize_analysis

_ROLES = KDC, DIRECTORY, CATALOG, NAMES, POLICIES, REPLICATION, FIRST = (
    "logons", "directory", "global catalog", "DNS", "policies", "replication", "PDC emulator")
_POLICY = re.compile(r"(?i)\\policies\\(\{[0-9A-F-]{36}\})")
_WELL_KNOWN = {"{31B2F340-016D-11D2-945F-00C04FB984F9}": "Default Domain Policy",
               "{6AC1786C-016F-11D2-945F-00C04FB984F9}": "Default Domain Controllers Policy"}
_SITES = re.compile(r"^(?:_ldap|_kerberos|_gc|_kpasswd)\._(?:tcp|udp)\.(?:.*\._msdcs\.|[^.]+\._sites\.)?(.+)$")
_PARTITIONS = ("domaindnszones.", "forestdnszones.")
_LOCAL = frozenset({"workgroup", "mshome", "localdomain", "local", ""})


@dataclass
class DomainName:
    name: str  # as DNS writes it, else the short one
    short_names: set[str] = field(default_factory=set)
    named_by: set[str] = field(default_factory=set)
    controllers: set[str] = field(default_factory=set)
    sought_by: set[str] = field(default_factory=set)  # hosts that DNS told nothing about it, where nothing else shows it


@dataclass
class DomainController:
    address: str
    names: list[str] = field(default_factory=list)
    domains: set[str] = field(default_factory=set)
    roles: set[str] = field(default_factory=set)  # what it answers as
    shown_by: set[str] = field(default_factory=set)
    systems: set[str] = field(default_factory=set)
    clients: set[str] = field(default_factory=set)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DomainAccount:
    """An account of a domain; a computer's own one has a name with a $."""

    name: str
    domain: str
    ways: Counter[str] = field(default_factory=Counter)  # how it logged on, and to what
    hosts: set[str] = field(default_factory=set)  # from where
    servers: set[str] = field(default_factory=set)
    accepted_count: int = 0
    refused_count: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DomainComputer:
    name: str
    domain: str
    addresses: set[str] = field(default_factory=set)
    systems: set[str] = field(default_factory=set)
    shown_by: set[str] = field(default_factory=set)
    accounts: set[str] = field(default_factory=set)  # of people, that were at work on it


@dataclass
class DomainFetch:
    """A policy or script that a host read from a controller, or a share it opened there."""

    server: str
    what: str
    kind: str  # policy, script, share
    clients: set[str] = field(default_factory=set)
    files: set[str] = field(default_factory=set)
    connect_count: int = 0
    refused_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DomainAnalysis:
    path: Path
    total_packets: int = 0
    domains: list[DomainName] = field(default_factory=list)
    controllers: list[DomainController] = field(default_factory=list)
    accounts: list[DomainAccount] = field(default_factory=list)
    computers: list[DomainComputer] = field(default_factory=list)
    fetched: list[DomainFetch] = field(default_factory=list)
    # Report -> severity -> findings on this domain's protocols that it tells.
    elsewhere: dict[str, Counter[str]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _dc_locator_domain(qname: str) -> str:
    """The domain that a lookup for a controller is about:
    _ldap._tcp.dc._msdcs.corp.example, _ldap._tcp.<site>._sites.corp.example and
    _kerberos._tcp.corp.example all name corp.example."""
    match = _SITES.match(str(qname or "").lower().strip("."))
    name = match[1] if match else ""
    for partition in _PARTITIONS:
        name = name.removeprefix(partition)
    return "" if name.startswith("_") or "." not in name else name


_DN_DC_RE = re.compile(r"(?i)(?:^|,)\s*DC=([A-Za-z0-9-]+)")


def _dn_domain(dn: str) -> str:
    """corp.example from "CN=x,DC=corp,DC=example"; the DNS application
    partitions name the same domain."""
    parts = [part.lower() for part in _DN_DC_RE.findall(dn or "")]
    if parts and parts[0] in ("domaindnszones", "forestdnszones"):
        parts = parts[1:]
    return ".".join(parts) if len(parts) >= 2 else ""


def split_account(text: str) -> tuple[str, str]:
    """(name, domain) of ``user@CORP.EXAMPLE``, ``CORP\\user`` or ``user``."""
    if "\\" in text:
        domain, _slash, name = text.partition("\\")
    else:
        name, _at, domain = text.rpartition("@") if "@" in text else (text, "", "")
    return name, domain


def _span(row: Any, *times: Optional[float]) -> None:
    for ts in times:
        if ts:
            row.first_seen = ts if row.first_seen is None or ts < row.first_seen else row.first_seen
            row.last_seen = ts if row.last_seen is None or ts > row.last_seen else row.last_seen


class _Directory:
    """Puts together what the reports know of each domain."""

    def __init__(self) -> None:
        self.domains: dict[str, DomainName] = {}  # by the first part of the name, which the short name mostly repeats
        self.other: dict[str, str] = {}  # a short name that doesn't -> that first part
        self.short: dict[str, set[str]] = {}  # first part -> short names, as servers give both
        self.sought: dict[str, set[str]] = {}  # domains that DNS doesn't know -> who asked
        self.controllers: dict[str, DomainController] = {}
        self.accounts: dict[tuple[str, str], DomainAccount] = {}
        self.computers: dict[tuple[str, str], DomainComputer] = {}
        self.fetched: dict[tuple[str, str, str], DomainFetch] = {}

    def key(self, domain: str) -> str:
        first = domain.lower().partition(".")[0]
        return self.other.get(first, first)

    def domain(self, name: str, by: str, controller: str = "") -> str:
        """The name under which a domain is told."""
        name = name.strip(". ")
        key = self.key(name)
        if key in _LOCAL or ":" in name:  # Kerberos calls its own realm of the nameless WELLKNOWN:ANONYMOUS
            return ""
        row = self.domains.get(key)
        if row is None:
            row = self.domains[key] = DomainName(name.lower() if "." in name else name)
        elif "." in name and "." not in row.name:
            row.short_names.add(row.name)
            row.name = name.lower()
        if "." not in name:
            row.short_names.add(name)
        row.named_by.add(by)
        if controller:
            row.controllers.add(controller)
        return row.name

    def told(self, domain: str) -> str:
        """A domain's full name, where only its short one was given."""
        row = self.domains.get(self.key(domain))
        return row.name if row else domain

    def controller(self, address: str, role: str, by: str, *, client: str = "", domain: str = "", times: Iterable[Optional[float]] = ()) -> None:
        row = self.controllers.get(address)
        if row is None:
            row = self.controllers[address] = DomainController(address)
        if role:
            row.roles.add(role)
        row.shown_by.add(by)
        if client:
            row.clients.add(client)
        if domain:
            row.domains.add(domain)
        _span(row, *times)

    def account(self, text: str, way: str, client: str, server: str, accepted: int, refused: int, reasons: Counter[str],
                *times: Optional[float]) -> None:
        name, domain = split_account(text)
        if not name or ":" in domain:
            return
        key = (name.lower(), self.key(domain))
        row = self.accounts.get(key)
        if row is None:
            row = self.accounts[key] = DomainAccount(name, domain)
        row.ways[way] += max(accepted + refused, 1)
        row.hosts.add(client)
        row.servers.add(server)
        row.accepted_count += accepted
        row.refused_count += refused
        row.reasons.update(reasons)
        _span(row, *times)

    def computer(self, name: str, domain: str, by: str, address: str = "", system: str = "") -> None:
        name = name.rstrip("$").partition(".")[0]
        if not name:
            return
        key = (name.lower(), self.key(domain))
        row = self.computers.get(key)
        if row is None:
            row = self.computers[key] = DomainComputer(name.upper(), domain)
        row.shown_by.add(by)
        if address:
            row.addresses.add(address)
        if system:
            row.systems.add(system)


def _from_kerberos(into: _Directory, kerberos: Any) -> None:
    realms = [into.domain(realm, "Kerberos") for realm in kerberos.realms]
    for address in kerberos.kdcs:
        into.controller(address, KDC, "Kerberos", domain=realms[0] if len(realms) == 1 else "")
    for row in kerberos.logons:
        realm = split_account(row.account)[1]
        if row.kdc in kerberos.kdcs:
            into.controller(row.kdc, KDC, "Kerberos", client=row.client, domain=into.domain(realm, "Kerberos", row.kdc) if realm else "",
                            times=(row.first_seen, row.last_seen))
        into.account(row.account, "Kerberos logon", row.client, row.kdc, row.granted_count, row.refused_count, row.reasons, row.first_seen,
                     row.last_seen)
        if row.granted_count and split_account(row.account)[0].endswith("$"):
            into.computer(split_account(row.account)[0], realm, "Kerberos", row.client)
    for use in kerberos.uses:
        if use.account:
            into.account(use.account, f"Kerberos to {use.carrier}", use.client, use.server, use.accepted_count, use.refused_count, use.reasons,
                         use.first_seen, use.last_seen)
            name, realm = split_account(use.account)
            if use.accepted_count and name.endswith("$"):
                into.computer(name, realm, "Kerberos", use.client)


def _short_names(into: _Directory, logons: Iterable[Any]) -> None:
    """A server's challenge gives its domain's short name and the full one."""
    for logon in logons:
        names = logon.challenge.names if logon.challenge is not None else {}
        computer, short, full = (names.get(number, "") for number in (1, 2, 4))  # MS-NLMP 2.2.2.1
        first = full.lower().partition(".")[0]
        if short and "." in full and short.lower() != computer.lower():
            into.short.setdefault(first, set()).add(short)
            if short.lower() != first:
                into.other[short.lower()] = first


def _from_tickets(into: _Directory, logons: Iterable[Any]) -> None:
    """A ticket names the realm of the server that takes it, also where the
    capture doesn't have the KDC."""
    for logon in logons:
        shown = logon.ticket.ticket if logon.ticket is not None else None
        if shown is not None and logon.accepted:
            into.domain(shown.realm, "Kerberos")


def _from_ntlm(into: _Directory, ntlm: Any) -> None:
    for server in ntlm.servers:
        if server.domain and server.domain.lower() not in (server.name.lower(), *_LOCAL):
            domain = into.domain(server.domain, "NTLM")
            if domain:
                into.computer(server.name, domain, "NTLM", server.address, server.system)
                if server.carriers["LDAP"]:  # a member of the domain that has its directory
                    into.controller(server.address, DIRECTORY, "NTLM", domain=into.domain(domain, "NTLM", server.address),
                                    times=(server.first_seen, server.last_seen))
    for logon in ntlm.logons:
        name, domain = split_account(logon.account)
        if into.key(domain) in into.domains:  # not an account of the server itself
            into.account(logon.account, f"NTLM to {logon.carrier}", logon.client, logon.server, logon.accepted_count, logon.refused_count,
                         logon.reasons,
                         logon.first_seen, logon.last_seen)
            if logon.workstation and logon.accepted_count:
                into.computer(logon.workstation, domain, "NTLM", logon.client, logon.system)


# What only an Active Directory has: other directories end in DC=example,DC=com, too.
_ACTIVE = re.compile(
    r"(?i)\b(?:sAMAccountName|objectCategory|userAccountControl|servicePrincipalName|nTSecurityDescriptor|objectSid|defaultNamingContext)\b"
    r"|\b(?:msDS-|gPC)\w+|1\.2\.840\.113556\.|CN=(?:Schema,CN=)?Configuration,DC=|CN=(?:Users|Builtin),DC=|OU=Domain Controllers,DC=")


def _from_ldap(into: _Directory, ldap: Any) -> None:
    asked = [row for row in ldap.searches if _ACTIVE.search(f"{row.base} {row.filter} {row.attributes}")]
    for search in asked:
        if search.entry_count and _dn_domain(search.base):  # it has them: a controller
            into.controller(search.server, DIRECTORY, "LDAP", client=search.client, times=(search.first_seen, search.last_seen))
    active = into.controllers.keys() | {row.server for row in asked}
    for search in ldap.searches:
        name = _dn_domain(search.base) if search.server in active else ""
        if name:
            into.domain(name, "LDAP", search.server if search.server in into.controllers else "")
    for logon in ldap.logons:
        name = _dn_domain(logon.account)
        if name and logon.server not in active and into.key(name) not in into.domains:
            continue
        if name or into.key(split_account(logon.account)[1]) in into.domains:
            if logon.how not in ("Kerberos", "NTLM"):  # these two are known from their tokens
                shown = f"{logon.account.partition(',')[0].partition('=')[2]}@{into.domain(name, 'LDAP')}" if name else logon.account
                into.account(shown, f"LDAP ({logon.how})", logon.client, logon.server, logon.accepted_count, logon.refused_count, logon.reasons,
                             logon.first_seen, logon.last_seen)
        if logon.server in into.controllers and logon.accepted_count:
            into.controller(logon.server, CATALOG if logon.port in (3268, 3269) else DIRECTORY, "LDAP", client=logon.client,
                            times=(logon.first_seen, logon.last_seen))
    for server in ldap.servers:
        if server in into.controllers:
            into.controller(server, DIRECTORY, "LDAP")


def _from_netbios(into: _Directory, netbios: Any) -> None:
    for group in netbios.workgroups:
        if group.is_domain or into.key(group.name) in into.domains:
            for address in group.controllers or ("",):
                into.domain(group.name, "NetBIOS", address)
    for host in netbios.hosts.values():
        domain = host.workgroup if into.key(host.workgroup) in into.domains else ""
        if host.is_domain_controller:
            into.controller(host.address, FIRST if "domain master browser" in host.roles else "", "NetBIOS",
                            domain=into.told(domain) if domain else "",
                            times=(host.first_seen, host.last_seen))
        elif domain and host.hostname and not host.address.startswith("169.254."):
            into.computer(host.hostname, domain, "NetBIOS", host.address, host.os)
    for asked in netbios.logons:
        for address in asked.answered_by:
            into.controller(address, KDC, "NetBIOS", client=asked.client,
                            domain=into.domain(asked.domain, "NetBIOS", address) if asked.domain else "",
                            times=(asked.first_seen, asked.last_seen))


def _from_dns(into: _Directory, dns: Any, lookups: Iterable[dict[str, Any]]) -> None:
    for name, addresses in dns.answers_by_qname.items():
        if ".pdc._msdcs." in name:
            for address in addresses:
                into.controller(address, FIRST, "DNS")
    known = set()
    for certain in (True, False):
        for row in lookups:
            domain = _dc_locator_domain(row["name"]) if ("._msdcs." in row["name"].lower()) == certain else ""
            # The same is asked under the name of a single controller, too.
            if not domain or not (certain or not any(domain.endswith("." + one) for one in known)):
                continue
            known.add(domain)
            if row["answers"]:
                into.domain(domain, "DNS")
            else:
                into.sought.setdefault(domain, set()).add(str(row["client"]))
    for server in dns.servers:
        if server.address in into.controllers and server.answered_count:
            into.controller(server.address, NAMES, "DNS", times=(server.first_seen, server.last_seen))


def _from_rpc(into: _Directory, rpc: Any) -> None:
    for talk in rpc.talks:
        # Only controllers have the first service, and only they let computers
        # prove themselves over the second, or refuse it.
        if talk.interface == "DRSUAPI" and talk.call_count > talk.refused_count + talk.unanswered_count:
            into.controller(talk.server, REPLICATION, "RPC", client=talk.client, times=(talk.first_seen, talk.last_seen))
        elif talk.interface == "NETLOGON" and talk.call_count > talk.unanswered_count and any("ServerAuthenticate" in name
                                                                                              for name in talk.operations):
            into.controller(talk.server, KDC, "RPC", client=talk.client, times=(talk.first_seen, talk.last_seen))


def _from_smb(into: _Directory, smb: Any) -> None:
    def fetch(server: str, what: str, kind: str, client: str, *times: Optional[float]) -> DomainFetch:
        row = into.fetched.setdefault((server, what.lower(), kind), DomainFetch(server, what, kind))
        if client:
            row.clients.add(client)
        _span(row, *times)
        return row

    clients: dict[str, set[str]] = {}
    for talk in smb.conversations:
        clients.setdefault(talk.server_ip, set()).add(talk.client_ip)
    for share in smb.shares:
        name = share.name.rpartition("\\")[2]
        holds = name.lower() in ("sysvol", "netlogon")
        if holds:
            into.controller(share.server_ip, POLICIES, "SMB", times=(share.first_seen, share.last_seen))
        if share.server_ip in into.controllers and name.upper() != "IPC$":
            row = fetch(share.server_ip, name, "share", "", share.first_seen, share.last_seen)
            row.connect_count += share.connect_count
            row.refused_count += share.refused
            if len(clients.get(share.server_ip, ())) == 1:
                row.clients |= clients[share.server_ip]
    for op in smb.files:
        if op.action not in ("Read", "Open") or not op.server_ip:
            continue
        found = _POLICY.search("\\" + op.path)
        share = str(op.share or "").rpartition("\\")[2].lower()
        if found:
            number = found[1].upper()
            row = fetch(op.server_ip, f"{_WELL_KNOWN[number]} {number}" if number in _WELL_KNOWN else number, "policy", op.client_ip or "", op.ts)
        elif share in ("sysvol", "netlogon") and re.search(r"(?i)\.(?:bat|cmd|vbs|vbe|js|ps1|exe|msi|kix)$", op.path):
            row = fetch(op.server_ip, op.path.rpartition("\\")[2], "script", op.client_ip or "", op.ts)
        else:
            continue
        if op.action == "Read":
            row.files.add(op.path.rpartition("\\")[2])


# The reports on the protocols of a domain, with the option that prints each.
_REPORTS: tuple[tuple[str, str, Callable[..., Any]], ...] = (
    ("Kerberos", "--kerberos", analyze_kerberos), ("LDAP", "--ldap", analyze_ldap), ("NTLM", "--ntlm", analyze_ntlm),
    ("NetBIOS", "--netbios", analyze_netbios),
    ("RPC", "--rpc", analyze_rpc), ("SMB", "--smb", analyze_smb),
)


@memoize_analysis
def analyze_domain(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> DomainAnalysis:
    view: dict[str, Any] = {"show_status": False, "packets": packets, "meta": meta}
    parts = {name: analyze(path, **view) for name, _flag, analyze in _REPORTS}
    dns, lookups = analyze_dns(path, **view), analyze_dns_queries(path, **view).queries
    names = names_by_address(analyze_hostname(path, None, **view).findings)

    into = _Directory()
    tokens = analyze_logon_tokens(path, **view).logons
    _short_names(into, tokens)
    _from_kerberos(into, parts["Kerberos"])
    _from_tickets(into, tokens)
    _from_dns(into, dns, lookups)
    for row in parts["NetBIOS"].workgroups:
        if row.is_domain:
            into.domain(row.name, "NetBIOS")
    _from_ntlm(into, parts["NTLM"])
    _from_netbios(into, parts["NetBIOS"])
    _from_rpc(into, parts["RPC"])
    _from_smb(into, parts["SMB"])
    _from_ldap(into, parts["LDAP"])
    _from_dns(into, dns, lookups)

    for key, domain in into.domains.items():
        domain.short_names |= into.short.get(key, set())
    for name, clients in into.sought.items():
        if into.key(name) not in {*into.domains, *_LOCAL}:
            into.domains[into.key(name)] = DomainName(name, sought_by=clients)
    summary = DomainAnalysis(path=path, total_packets=dns.total_packets, domains=list(into.domains.values()))
    if not into.domains and not into.controllers:
        return summary
    for address, controller in into.controllers.items():
        controller.names = names.get(address, [])[:4]
        controller.domains = {into.told(domain) for domain in controller.domains}
        found = [domain.name for domain in into.domains.values() if domain.named_by]
        if not controller.domains and len(found) == 1:
            controller.domains.add(found[0])
        for domain in controller.domains:
            if into.key(domain) in into.domains:
                into.domains[into.key(domain)].controllers.add(address)
    by_name = {name.lower().partition(".")[0] for one in into.controllers.values() for name in one.names}
    for account in into.accounts.values():
        account.domain = into.told(account.domain)
        for server in account.servers & into.controllers.keys():
            into.controllers[server].clients |= account.hosts
    for key, computer in list(into.computers.items()):
        computer.domain = into.told(computer.domain)
        same = {address for address in computer.addresses if address in into.controllers}
        if same or computer.name.lower() in by_name:  # listed as a controller
            for address in same:
                into.controllers[address].systems |= computer.systems
            del into.computers[key]
            continue
        computer.accounts = {account.name for account in into.accounts.values()
                             if not account.name.endswith("$") and account.accepted_count and account.hosts & computer.addresses}
    summary.controllers = list(into.controllers.values())
    summary.accounts, summary.computers, summary.fetched = list(into.accounts.values()), list(into.computers.values()), list(into.fetched.values())
    for name, flag, _analyze in _REPORTS:
        found: Counter[str] = Counter()
        for record in (*(getattr(parts[name], "detections", None) or ()), *(getattr(parts[name], "anomalies", None) or ())):
            severity = read(record).severity
            if not told_elsewhere(record) and severity_rank(severity) >= 2:
                found[("info", "low", "medium", "high", "critical")[severity_rank(severity)]] += 1
        if found:
            summary.elsewhere[f"{name} {flag}"] = found
    for part in (*parts.values(), dns):
        summary.errors.extend(error for error in part.errors if error not in summary.errors)
    for row in (*summary.controllers, *summary.accounts, *summary.fetched):
        _span(summary, row.first_seen, row.last_seen)
    _order(summary)
    return summary


def _place(address: str) -> tuple:
    found = ip_object(address)
    return (found.version, int(found)) if found is not None and is_unicast_host_ip(address) else (9, 0)


def _order(summary: DomainAnalysis) -> None:
    summary.domains.sort(key=lambda row: (not row.named_by, -len(row.controllers), -len(row.named_by), row.name))
    summary.controllers.sort(key=lambda row: (-len(row.roles), _place(row.address), row.address))
    summary.accounts.sort(key=lambda row: (row.name.endswith("$"), -row.accepted_count - row.refused_count, row.name.lower(), row.domain))
    summary.computers.sort(key=lambda row: (row.domain, row.name))
    summary.fetched.sort(key=lambda row: (("policy", "script", "share").index(row.kind), row.first_seen or 0.0, row.server, row.what))


def roles_of(row: DomainController) -> list[str]:
    return [role for role in _ROLES if role in row.roles]
