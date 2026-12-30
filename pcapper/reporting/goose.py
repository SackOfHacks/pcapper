"""The report of IEC 61850 GOOSE: findings, who publishes which control block,
and how the states changed; the routed form with its signatures. -v adds the
last values of each data set."""

from __future__ import annotations

from ..goose import GooseSummary
from . import _style as st
from ._kv import findings_for


def render_goose_summary(summary: GooseSummary, verbose: bool = False) -> str:
    rep = st.Report("GOOSE", summary.path)
    findings = findings_for(summary)
    if not summary.goose_packets and not summary.routed and not st.material(findings):
        return rep.absent("GOOSE traffic", summary.errors)
    severity, text = st.verdict(findings, high="messages that the publisher didn't send", medium="GOOSE messages to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.goose_packets, "GOOSE message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rows = summary.publishers
    rep.scope(st.join([
        f"{st.plural(len({row.publisher for row in rows}), 'publisher')} -> {st.plural(len({row.group for row in rows}), 'group')}",
        st.plural(len({(row.control_block, row.app_id) for row in rows}), "control block"),
        st.plural(sum(row.change_count for row in rows), "change", "changes") + " of state",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Changes of state", st.table(
        ["Time", "Packet", "Control block", "Publisher", "State", "What changed"],
        [[st.ts(row.ts), st.count(row.packet), row.control_block, row.publisher, st.count(int(row.state)), row.what] for row in summary.changes],
        align="lrllrl", noun="change", keep=("Control block",), below={"Publisher": ()},
    ))
    rep.section("Published", st.table(
        ["Control block", "Publisher", "Group", "APPID", "Mark", "Messages", "Copies", "Missing", "Every", "State", "First", "Last"],
        [[row.control_block, row.publisher, row.group, row.app_id, row.marks or "-", st.count(row.frames), st.count(row.copy_count) if row.copy_count else "-", st.count(row.missing_count) if row.missing_count else "-",
          st.duration(((row.last_seen or 0.0) - (row.first_seen or 0.0)) / (row.frames - 1)) if row.frames > 1 else "-",
          st.count(row.max_state) if row.min_state == row.max_state else f"{st.count(row.min_state)} to {st.count(row.max_state)}",
          st.ts(row.first_seen), st.ts(row.last_seen)] for row in rows],
        align="lllllrrrrrll", noun="control block", spare=("Mark", "Copies", "Missing"), keep=("Control block",), below={"First": (), "Last": ()},
    ))
    rep.section("Routed", st.table(
        ["Publisher", "Group", "Port", "Messages", "Signed", "Encrypted", "Sampled values", "Key IDs"],
        [[row.publisher, row.group, row.port, st.count(row.messages), st.count(row.signed_count) if row.signed_count else "-",
          st.count(row.encrypted_count) if row.encrypted_count else "-", st.count(row.sv_count) if row.sv_count else "-", ", ".join(row.key_ids[:6])]
         for row in summary.routed],
        align="lllrrrrl", noun="publisher", spare=("Encrypted", "Sampled values"),
    ))
    rep.section("Last values", st.table(
        ["Control block", "Data set", "Values"], [[row.control_block, row.dataset or "-", ", ".join(row.values) or "-"] for row in rows],
        align="lll", max_rows=None,
    ), detail=True)
    rep.chain(
        ("--mms", "what clients read and wrote at the same devices"),
        ("--sv", "the sampled values on the same network"),
    )
    return rep.render()
