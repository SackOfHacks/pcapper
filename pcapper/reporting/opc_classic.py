"""The report of OPC Classic: what every OT protocol's says, with the sessions,
the items and the events that the servers reported."""

from __future__ import annotations

from ..opc_classic import OpcClassicAnalysis
from . import _style as st
from ._ot import ot_report


def render_opc_classic_summary(summary: OpcClassicAnalysis, verbose: bool = False) -> str:
    several = len({row.server for row in [*summary.items, *summary.events]}) > 1

    def sections(rep: st.Report) -> None:
        rep.section("Sessions", st.table(
            ["Client", "Server", "Application", "Account", "Groups", "Connections", "Requests", "Refused", "No answer", "First", "Last"],
            [[row.client, row.server, row.application or "-", row.account or "-", st.listing(row.groups, 2) or "-", st.count(row.connection_count),
              st.count(row.request_count), st.count(row.refused_count) if row.refused_count else "-",
              st.count(row.unanswered_count) if row.unanswered_count else "-", st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.opc_sessions],
            align="lllllrrrrll", noun="session", spare=("Application", "Account", "Groups", "Refused", "No answer"), below={"First": (), "Last": ()},
        ))
        rep.section("Items", st.table(
            ["Item", "Server", "Type", "Access", "Read", "Reported", "Written", "Client", "Stood at"],
            [[row.item, row.server if several else "-", row.kind or "-", row.access or "-", st.count(row.read_count) if row.read_count else "-",
              st.count(row.report_count) if row.report_count else "-", st.count(row.write_count) if row.write_count else "-",
              st.several(row.clients) if row.clients else "-", st.several(row.said) if row.said else "-"] for row in summary.items],
            align="llllrrrll", noun="item", spare=("Server", "Type", "Access", "Read", "Reported", "Written", "Client"), keep=("Item",),
        ))
        rep.section("Events", st.table(
            ["Source", "Server", "Message", "Condition", "Severity", "Times", "First", "Last"],
            [[row.source or "-", row.server if several else "-", row.text or "-", row.condition or "-", st.count(row.max_severity), st.count(row.event_count),
              st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.events],
            align="llllrrll", noun="event", spare=("Server", "Condition"),
        ))

    return ot_report("OPC Classic", summary, more=sections)
