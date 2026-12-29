"""Rendered output for --decrypt: which TLS and SSH connections the keys
opened, what was in them, and why the others stayed closed."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from ..decryption import DecryptedConnection, DecryptSummary
from . import _style as st


def _table(protocol: str, rows: list[DecryptedConnection]) -> list[str]:
    more = ["First", "Packet", "File"] if st.verbose() else []
    return st.table(
        ["#", "Client", "Server", "Account" if protocol == "SSH" else "Name", "Done" if protocol == "SSH" else "Holds", "Sent", "Received", *more],
        [[row.number, row.client, row.server, row.name or "-", row.holds, st.size(row.sent), st.size(row.received)]
         + ([st.ts(row.first_seen), st.count(row.packet), Path(row.output).name] if more else []) for row in rows],
        align="rllllrrlrl", noun="connection",
    )


def render_decrypt_summary(summary: DecryptSummary) -> str:
    rep = st.Report("Decryption", summary.path)
    told = []
    for protocol in summary.keylogs:
        found = [row for row in summary.connections if row.protocol == protocol]
        told.append(f"{st.count(sum(bool(row.output) for row in found))} of {st.plural(len(found), f'{protocol} connection')} decrypted" if found
                    else f"no {protocol} connection in the capture")
    opened = [row for row in summary.connections if row.output]
    closed = [row for row in summary.connections if not row.output]
    rep.headline(False, st.join(told) or "nothing decrypted", st.join([
        f"{st.size(sum(row.sent for row in opened))} sent, {st.size(sum(row.received for row in opened))} received by the clients",
        f"written to {summary.output_dir}",
    ]) if opened else "")
    rep.scope(st.join(f"{st.count(count)} not decrypted: {why}" for why, count in Counter(row.why_not for row in closed).most_common()))
    rep.errors(summary.errors)
    for protocol in summary.keylogs:
        rep.section(f"{protocol} decrypted", _table(protocol, [row for row in opened if row.protocol == protocol]))
    rep.section("Not decrypted", st.table(
        ["Protocol", "#", "Client", "Server", "Name", "Why"],
        [[row.protocol, row.number, row.client, row.server, row.name or "-", row.why_not] for row in closed],
        align="lrllll", noun="connection", spare=("Name",),
    ))
    rep.section("Notes", st.bullets(summary.notes, max_items=None, noun="note"))
    rep.section("Key logs", st.kv(list(summary.keylogs.items())), detail=True)
    if summary.plain_captures:
        one = len(summary.plain_captures) == 1
        rep.chain((f'pcapper "{summary.plain_captures[0] if one else summary.output_dir}" {"" if one else "-r -summarize "}--http --files --creds',
                   "what was in the TLS connections, for these and every other report to read"))
    return rep.render()
