"""Rendered output for WMI: what was done at which computer and what came of
it, who had a session with which account, what was asked for, and the command
lines that name wmic."""

from __future__ import annotations

from collections import Counter

from ..winrm import shortened
from ..wmic import WmiAct, WmicSummary
from . import _style as st
from ._kv import findings_for


def _outcome(act: WmiAct) -> str:
    way = act.outcome.split(" ")[0]
    return st.good(act.outcome) if way in ("done", "started") else st.bad(act.outcome) if way in ("refused", "failed") else act.outcome


def _beneath(act: WmiAct) -> str:
    about = st.join([f"packet {act.packet:,}", act.namespace, f"as {act.account}" if act.account else ""])
    return "\n".join(line for line in (shortened(act.text), about) if line)


def render_wmic_summary(summary: WmicSummary, verbose: bool = False) -> str:
    rep = st.Report("WMI", summary.path)
    findings = findings_for(summary)
    if not summary.sessions and not summary.commands:
        return rep.absent("WMI traffic", summary.errors)
    severity, text = st.verdict(findings, high="remote commands to investigate", medium="remote administration to review")
    first, last = summary.first_seen, summary.last_seen
    calls, sealed = sum(row.call_count for row in summary.sessions), sum(row.sealed_count for row in summary.sessions)
    rep.headline(severity, text, st.join([
        st.plural(calls, "call") + (f", {st.count(sealed)} sealed" if sealed else "") if calls else "",
        st.plural(len(summary.commands), "command line") if summary.commands else "",
        st.duration(last - first) if first is not None and last is not None else "", st.ts_range(first, last) if first is not None else "",
    ]))
    if summary.sessions:
        rep.scope(f"{st.plural(len({row.client for row in summary.sessions}), 'client')} -> "
                  f"{st.plural(len({row.server for row in summary.sessions}), 'computer')}")
    rep.errors(summary.errors)
    rep.findings(findings)
    did = [act for act in summary.acts if not act.asks]
    rep.section("What was done", st.table(
        ["Time", "Client -> server", "Call", "Outcome"],
        [[st.ts(act.ts), st.flow(act.client, act.server), f"{act.what}, sealed" if act.sealed else act.what, _outcome(act)] for act in did],
        noun="call", beneath=[_beneath(act) for act in did],
    ))
    rep.section("Sessions", st.table(
        ["Start", "Client -> server", "Account", "Client's name", "Namespaces", "Calls", "Sealed", "Refused", "Duration"],
        [[st.ts(row.first_seen), st.flow(row.client, row.server), row.account or "-", row.computer or "-", ", ".join(row.namespaces) or "-",
          st.count(row.call_count), st.count(row.sealed_count) if row.sealed_count else "-",
          st.bad(st.count(row.refused_count)) if row.refused_count else "-",
          st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0))] for row in summary.sessions],
        align="lllllrrrr", noun="session", spare=("Sealed", "Refused", "Client's name"), keep=("Account",),
        below={"Namespaces": [f"in {', '.join(row.namespaces)}" if row.namespaces else "" for row in summary.sessions]},
    ))
    asked: Counter[tuple[str, str]] = Counter((act.what, act.text or "sealed") for act in summary.acts if act.asks)
    rep.section("Asked for", st.ranked(
        ["What", "Of", "Times"], [[what, text_of_it, st.count(n)] for (what, text_of_it), n in asked.most_common()], align="llr", noun="question",
        widths=(None, 90)))
    rep.section("Command lines", st.table(
        ["Time", "Packet", "Flow", "Command"],
        [[st.ts(row.ts), st.count(row.packet), st.flow(row.src, row.dst), shortened(row.text)] for row in summary.commands], align="lrll",
        noun="command line"))
    host = st.focus_host(findings) or next((row.client for row in summary.sessions), "")
    rep.chain(
        ("--ntlm", "the logons of these sessions") if any(row.account for row in summary.sessions) else
        ("--kerberos", "the tickets of these sessions: their account is in there") if summary.sessions else None,
        ("--smb", "files that the commands wrote and the client read") if any("\\\\" in act.text or ">" in act.text for act in did) else None,
        (f"--timeline -ip {host}", "what the client did before and after") if host else None,
        ("--rpc", "the other remote calls") if summary.sessions else None,
    )
    return rep.render()
