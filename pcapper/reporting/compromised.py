"""--compromised: which hosts look compromised, and what speaks for it, in the
order it happened."""

from __future__ import annotations

from ..compromised import ATTACKER, CompromisedHost, CompromiseSummary, Sign
from ..threats import flag_of
from ..utils import is_public_ip
from . import _style as st

_HOSTS = 5  # whose stories the default view tells
_STEPS = 8  # of each


def _name(host: CompromisedHost) -> str:
    return st.join([host.hostname, "domain controller" if host.is_domain_controller else ""], ", ") or "-"


def _story(host: CompromisedHost, names: dict[str, str]) -> list[str]:
    """Its signs in order of time. The default view keeps the gravest ones."""
    signs = list(host.signs)
    if not st.verbose() and len(signs) > _STEPS:
        kept = {id(sign) for sign in sorted(signs, key=lambda sign: (not sign.role, -st.sev_rank(sign.severity)))[:_STEPS]}
        signs = [sign for sign in signs if id(sign) in kept]
    lines = st.table(
        ["Time", "Severity", "Tactic", "What", "With"],
        [[st.ts(sign.ts) if sign.ts else "-", st.badge(sign.severity), sign.tactic or "-", sign.title, _peers(sign, names)] for sign in signs],
        align="lllll", max_rows=None, keep=("What",), beneath=[_detail(sign) for sign in signs], below={"Tactic": ()},
    )
    return lines + ([st.more(len(host.signs) - len(signs), "sign")] if len(signs) < len(host.signs) else [])


def _peers(sign: Sign, names: dict[str, str]) -> str:
    if not sign.peers:
        return "-"
    first = sign.peers[0]
    return (names.get(first) if len(sign.peers) == 1 and is_public_ip(first) and names.get(first) else first) + (
        f" +{len(sign.peers) - 1}" if len(sign.peers) > 1 else "")


def _detail(sign: Sign) -> str:
    flag = flag_of(sign.source)
    return st.join([sign.detail if st.verbose() else st.cut(sign.detail, 96), flag])


def render_compromised_summary(summary: CompromiseSummary, limit: int = 20, verbose: bool = False) -> str:
    rep = st.Report("Compromise", summary.path)
    hosts, names = summary.compromised_hosts, summary.names
    assessed = f"{st.plural(summary.host_count, 'host')} of the network looked at" if summary.host_count else "no host with an IP address"
    if hosts:
        worst = max(hosts, key=lambda host: st.sev_rank(host.severity)).severity
        rep.headline(worst, f"{st.plural(len(hosts), 'host')} {'looks' if len(hosts) == 1 else 'look'} compromised", st.join([
            assessed,
            f"{st.plural(len(summary.outside_hosts), 'public host')} behind it" if summary.outside_hosts else "",
            st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
        ]))
    else:
        rep.headline(None, "no host looks compromised", assessed)
    lone = summary.single_signs
    if lone:
        rep.scope(f"{st.plural(len(lone), 'host')} with a single sign of medium severity" + ("" if st.verbose() else " (-v lists them)"))
    rep.errors(summary.errors)
    changers = {client: devices for client, devices in summary.device_changers.items() if client not in {host.ip for host in hosts}}
    if changers:
        changed = {device for devices in changers.values() for device in devices}
        rep.note("OT", f"{st.plural(len(changed), 'device')} changed by {st.listing(list(changers), 3)}: "
                       "by itself no sign, as engineers do the same")

    rep.section("Hosts", st.table(
        ["Host", "Name", "Severity", "Looks", "Signs", "First", "Last"],
        [[host.ip, _name(host), st.badge(host.severity), ", ".join(host.roles), st.count(len(host.accusing)),
          st.ts(host.first_seen) if host.first_seen else "-", st.ts(host.last_seen) if host.last_seen else "-"] for host in hosts],
        align="llllrll", noun="host",
    ))
    told = hosts if st.verbose() else hosts[:_HOSTS]
    for host in told:
        rep.section(st.join([host.ip, host.hostname], " "), _story(host, names))
    rep.section("Public hosts behind it", st.table(
        ["Address", "Name", "What for", "Hosts", "First", "Last"],
        [[row.ip, row.hostname or "-", ", ".join(row.tactics), st.listing(row.hosts, 2),
          st.ts(row.first_seen) if row.first_seen else "-", st.ts(row.last_seen) if row.last_seen else "-"] for row in summary.outside_hosts],
        align="llllll", noun="host", spare=("Name",),
    ))
    rep.section("Files", st.table(
        ["Name", "SHA-256", "Hosts"], [[row.name, row.sha256, st.listing(row.hosts, 2)] for row in summary.files], align="lll", noun="file",
    ))
    rep.section("Accounts used on these hosts", st.table(
        ["Account", "Host", "By", "At"],
        [[row.account, row.host, ", ".join(row.protocols), st.listing(row.servers, 3)] for row in summary.accounts], align="llll", noun="account",
    ))
    rep.section("Single signs", st.table(
        ["Host", "Name", "Looks", "What", "With", "Time"],
        [[host.ip, _name(host), ", ".join(host.roles), host.accusing[0].title, _peers(host.accusing[0], names),
          st.ts(host.first_seen) if host.first_seen else "-"] for host in lone],
        align="llllll", max_rows=None,
    ), detail=True)

    first = hosts[0].ip if hosts else ""
    rep.chain(
        (f"--hostdetails -ip {first}", "everything about that host") if first else None,
        (f"--timeline -ip {first}", "what it did before the first sign, and after") if first else None,
        ("--mitre", "the same by tactic and technique") if hosts else None,
        ("--scan", "whom it looked for") if any(ATTACKER in host.roles for host in hosts) else None,
        ("--ot-commands", "who changed which OT device") if summary.device_changers else None,
        ("--threats", "every finding, also those that accuse nobody"),
    )
    return rep.render()
