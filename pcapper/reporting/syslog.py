"""Rendered output for syslog: what the logs prove, then the devices that send
them, the logons and commands they tell of, and their messages, the worst first."""

from __future__ import annotations

from ..syslog import SyslogKind, SyslogSummary
from ..syslog_text import LEVELS
from . import _style as st
from ._common import _redact_in_text
from ._kv import counter_line, findings_for

_STYLE = {"emergency": st.bad, "alert": st.bad, "critical": st.bad, "error": st.caution, "warning": st.caution}


def _level(level: str) -> str:
    return _STYLE.get(level, str)(level)


def _rank(level: str) -> int:
    return LEVELS.index(level) if level in LEVELS else len(LEVELS)


def _device(row: object) -> str:
    """The name in the messages, with the address when it is another."""
    device, sender = str(getattr(row, "device")), str(getattr(row, "sender"))
    return device if device == sender else f"{device} ({sender})"


def render_syslog_summary(summary: SyslogSummary) -> str:
    rep = st.Report("Syslog", summary.path)
    findings = findings_for(summary)
    if not summary.message_count:
        return rep.absent("syslog messages", summary.errors)
    severity, text = st.verdict(findings, high="the logs tell of an attack", medium="log messages to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.message_count, "log message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    worst = sum(count for level, count in summary.levels.items() if _rank(level) <= 2)
    senders, collectors = {row.sender for row in summary.devices}, {row.collector for row in summary.devices}
    rep.scope(st.join([
        f"{st.plural(len(senders), 'sender')} -> {st.plural(len(collectors), 'collector')}",
        f"{st.plural(worst, 'message')} of level critical or worse" if worst else "",
        f"{st.plural(summary.other_count, 'packet')} for a collector without text" if summary.other_count else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    rep.section("Devices", st.table(
        ["Sender", "Calls itself", "Programs", "Messages", "Levels", "Collector", "First", "Last"],
        [[row.sender, st.several(row.names, 2) or "-", st.several(row.programs, 3) or "-", st.count(row.message_count),
          st.join(f"{level} ({st.count(row.levels[level])})" for level in sorted(row.levels, key=_rank)[: None if st.verbose() else 3]),
          row.collector, st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.devices],
        align="lllrllll", noun="device", spare=("Calls itself", "Programs"), below={"Last": (), "Programs": (), "Levels": ()},
    ))
    rep.section("Logons that the devices tell of", st.table(
        ["Device", "User", "From", "By", "Result", "Times", "First", "Last"],
        [[_device(row), row.user or "-", row.source or "-", row.way or "-", st.caution(row.result) if row.result == "refused" else row.result,
          st.count(row.logon_count), st.ts(row.first_seen), st.ts(row.last_seen)]
         for row in sorted(summary.logons, key=lambda row: (-row.logon_count, row.device, row.user))],
        align="lllllrll", noun="logon", spare=("By",), below={"Last": ()},
    ))
    acts = [_redact_in_text(row.what) for row in summary.acts]
    rep.section("What was done on the devices", st.table(
        ["Time", "Packet", "Device", "User", "From", "What", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), _device(row), row.user or "-", row.source or "-", what, row.outcome or "-"]
         for row, what in zip(summary.acts, acts)],
        align="lrlllll", noun="act", spare=("From", "Outcome"), keep=("What",), below={"What": acts},
    ))
    rep.section("Connections that a firewall stopped", st.table(
        ["Device", "From", "To", "Service", "Times", "First", "Last"],
        [[_device(row), row.source, row.target, row.service or "-", st.count(row.block_count), st.ts(row.first_seen), st.ts(row.last_seen)]
         for row in summary.blocks],
        align="llllrll", noun="connection", below={"Last": ()},
    ))
    kinds: list[SyslogKind] = sorted(summary.kinds.values(), key=lambda row: (_rank(row.level), -row.message_count, row.example))
    examples = [_redact_in_text(row.example) for row in kinds]
    rep.section("Kinds of messages", st.table(
        ["Level", "Times", "Device", "Program", "Message", "First"],
        [[_level(row.level), st.count(row.message_count), _device(row), row.program or "-", example, st.ts(row.first_seen)]
         for row, example in zip(kinds, examples)],
        align="lrllll", noun="kind", spare=("Program",), keep=("Message",), below={"First": (), "Message": examples},
    ))
    rep.section("Messages", st.table(
        ["Time", "Packet", "Sent at", "Device", "Program", "Level", "Message"],
        [[st.ts(row.ts), st.count(row.packet), row.logged or "-", _device(row), row.program or "-", _level(row.level), _redact_in_text(row.text)]
         for row in summary.messages],
        align="lrlllll", noun="message", spare=("Sent at", "Program"),
    ), detail=True)
    rep.section("Levels and facilities", st.kv([
        counter_line("Levels", summary.levels, None), counter_line("Facilities", summary.facilities, None)]), detail=True)

    host = st.focus_host(findings)
    rep.chain(
        (f"--timeline -ip {host}", "what it did before and after") if host and st.material(findings) else None,
        ("--ssh", "the same logons as the network saw them") if any(row.way.startswith("SSH") for row in summary.logons) else None,
        ("--creds", "passwords that stand in log messages") if summary.message_count else None,
        ("--hostnames", "what else names the devices") if summary.devices else None,
    )
    return rep.render()
