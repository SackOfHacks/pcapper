"""Rendered output for WMI: what was done at which computer, what came of it
and what followed, who had a session with which account, what was asked for and
how much was told, and the command lines that use WMI."""

from __future__ import annotations

from collections import defaultdict

from ..winrm import shortened
from ..wmi import WmiAct, WmiSession, WmiSummary
from . import _style as st
from ._kv import findings_for


def _outcome(act: WmiAct) -> str:
    way = act.outcome.split(" ")[0]
    return st.good(act.outcome) if way in ("done", "started") else st.bad(act.outcome) if way in ("refused", "failed") else act.outcome


def _beneath(act: WmiAct) -> str:
    about = st.join([
        f"packet {act.packet:,}", act.namespace, f"as {act.account}" if act.account else "", "over WinRM" if act.over == "WinRM" else ""])
    text = act.text if st.verbose() else shortened(act.text)
    decoded = f"decoded: {act.decoded if st.verbose() else shortened(act.decoded)}" if act.decoded else ""
    serves = f"for the output of packet {act.serves:,}" if act.serves else ""
    lines = [" ".join(line.split()) for line in (text, decoded, *act.followed, serves, about) if line]
    return "\n".join(lines if st.verbose() else (st.cut(line, st.LINE_WIDTH - 4) for line in lines))


def _program(row: WmiSession) -> str:
    """What the client says of itself."""
    return st.join([row.computer, f"process {row.process}" if row.process else "",
                    f"started {st.ts(row.process_started)}" if row.process_started and st.verbose() else ""], ", ")


def _about(row: WmiSession) -> str:
    named = st.join([f"calls itself {row.server_name}" if row.server_name else "",
                     f"is also at {st.listing(row.server_addresses, 4)}" if row.server_addresses else ""], " and ")
    return st.join([f"in {', '.join(row.namespaces)}" if row.namespaces else "", f"the server {named}" if named else "",
                    "over WinRM" if row.over == "WinRM" else ""])


def _asked(summary: WmiSummary) -> tuple[list[str], list[str]]:
    """The questions, the same one once, and the first rows of their answers."""
    groups: dict[tuple[str, str], list[WmiAct]] = defaultdict(list)
    for act in summary.acts:
        if act.asks:
            groups[act.what, act.text or ("sealed" if act.sealed else "-")].append(act)
    ordered = sorted(groups.items(), key=lambda pair: (-len(pair[1]), pair[1][0].packet))
    clients = len({act.client for act in summary.acts if act.asks})
    rows, answers = [], []
    for (what, text), told in ordered:
        counted = [act.row_count for act in told if act.row_count is not None]
        rows.append([what, " ".join(text.split()), told[0].about or "-", st.count(max(counted)) if counted else "-", st.count(len(told)),
                     *([st.listing(dict.fromkeys(act.client for act in told), 1)] if clients > 1 else [])])
        if known := next((act for act in told if act.rows), None):
            left = (known.row_count or 0) - len(known.rows)
            asked = " ".join(text.split())
            answers += [f"{asked}: {row}" for row in known.rows] + ([f"{asked}: +{left:,} more"] if left > 0 else [])
    return st.table(["What", "Of", "Tells", "Rows", "Times"] + (["By"] if clients > 1 else []), rows, align="lllrrl", noun="question",
                    spare=("Tells", "Rows"), keep=("Tells",)), st.bullets(answers, max_items=None)


def render_wmi_summary(summary: WmiSummary, verbose: bool = False) -> str:
    del verbose  # the CLI sets it for every report (_common.set_verbose_output)
    rep = st.Report("WMI", summary.path)
    findings = findings_for(summary)
    if not summary.sessions and not summary.commands:
        return rep.absent("WMI traffic", summary.errors)
    severity, text = st.verdict(findings, high="remote commands to investigate", medium="remote administration to review")
    first, last = summary.first_seen, summary.last_seen
    calls, sealed = sum(row.call_count for row in summary.sessions), sum(row.sealed_count for row in summary.sessions)
    did = [act for act in summary.acts if not act.asks]
    rep.headline(severity, text, st.join([
        st.plural(calls, "call") + (f", {st.count(sealed)} sealed" if sealed else "") if calls else "",
        st.plural(len(summary.commands), "command line") if summary.commands else "",
        st.duration(last - first) if first is not None and last is not None else "", st.ts_range(first, last) if first is not None else "",
    ]))
    if summary.sessions:
        started = sum(act.starts and act.outcome.split(" ")[0] not in ("refused", "failed") for act in did)
        rep.scope(st.join([
            f"{st.plural(len({row.client for row in summary.sessions}), 'client')} -> "
            f"{st.plural(len({row.server for row in summary.sessions}), 'computer')}",
            f"{st.plural(started, 'process', 'processes')} started" if started else "",
        ]))
    if summary.sealed_winrm_count:
        rep.note("WINRM", f"{st.plural(summary.sealed_winrm_count, 'sealed session')} of WinRM may carry WMI as well (--winrm)")
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("What was done", st.table(
        ["Time", "Client -> server", "Call", "Outcome"],
        [[st.ts(act.ts), st.flow(act.client, act.server), f"{act.what}, sealed" if act.sealed else act.what, _outcome(act)] for act in did],
        noun="call", beneath=[_beneath(act) for act in did],
    ))
    rep.section("Sessions", st.table(
        ["Start", "Client -> server", "Account", "Client's program", "Calls", "Sealed", "Refused", "Duration"],
        [[st.ts(row.first_seen), st.flow(row.client, row.server), row.account or "-", _program(row) or "-",
          st.count(row.call_count), st.count(row.sealed_count) if row.sealed_count else "-",
          st.bad(st.count(row.refused_count)) if row.refused_count else "-",
          st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0))] for row in summary.sessions],
        align="llllrrrr", noun="session", spare=("Sealed", "Refused", "Client's program"), keep=("Account",),
        beneath=[_about(row) for row in summary.sessions],
    ))
    asked, answers = _asked(summary)
    rep.section("Asked for", asked)
    rep.section("Answers", answers, detail=True)
    rep.section("Command lines", st.table(
        ["Time", "Packet", "Flow", "Command"],
        [[st.ts(row.ts), st.count(row.packet), st.flow(row.src, row.dst), shortened(row.text)] for row in summary.commands], align="lrll",
        noun="command line"))
    host = st.focus_host(findings) or next((row.client for row in summary.sessions), "")
    target = next((act.server for act in did if act.starts), "")
    direct = [row for row in summary.sessions if row.over == "DCOM"]
    fetched = any("its output over SMB" in line for act in did for line in act.followed)
    rep.chain(
        ("--files", "the output that the client read, hashed and extractable") if fetched else
        ("--smb", "files that the commands wrote and the client read") if any("\\\\" in act.text or ">" in act.text for act in did) else None,
        (f"--timeline -ip {target}", "what else the computer did after the program had started") if target else
        (f"--timeline -ip {host}", "what the client did before and after") if host else None,
        ("--ntlm", "the logons of these sessions") if any(row.account for row in direct) else
        ("--kerberos", "the tickets of these sessions: their account is in there") if direct else None,
        ("--winrm", "its sessions, and commands in clear") if len(direct) < len(summary.sessions) or summary.sealed_winrm_count else None,
        ("--rpc", "the other remote calls") if direct else None,
    )
    return rep.render()
