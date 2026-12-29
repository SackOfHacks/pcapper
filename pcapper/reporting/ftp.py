"""Rendered output for FTP: findings, who logged on where, every file that moved
with its outcome, what the listings showed, what was changed on the servers and
what they refused; the servers with their greeting. -v adds the commands."""

from __future__ import annotations

from ..ftp import FtpLogon, FtpMove, FtpSummary
from . import _style as st
from ._kv import counter_line, findings_for


def _place(address: str, port: int) -> str:
    return address if port == 21 else f"{address}:{port}"


def _volume(count: int, size: int) -> str:
    return st.count(count) + (f" ({st.size(size)})" if size else "") if count else "-"


def _logon(row: FtpLogon) -> str:
    return st.caution(row.logon) if row.logon == "refused" else row.logon


def _result(move: FtpMove) -> str:
    if move.result == "refused":
        return st.caution(f"refused ({move.reply})")
    return move.result or "no answer captured"


def _size(move: FtpMove) -> str:
    return "-" if move.size is None else st.size(move.size)


def _path(path: str) -> str:
    """The end of a long path: that is where the file's name stands."""
    return path if st.verbose() or len(path) <= 60 else "…" + path[-59:]


def _captured(move: FtpMove) -> str:
    """Only where it isn't all of the file."""
    if move.size is None or move.captured >= move.size:
        return "-"
    return st.size(move.captured) if move.captured else "nothing"


def render_ftp_summary(summary: FtpSummary) -> str:
    rep = st.Report("FTP", summary.path)
    findings = findings_for(summary)
    notes = st.bullets(summary.notes, max_items=None)
    if not summary.session_count:
        if not notes:
            return rep.absent("FTP control connection", summary.errors)
        rep.headline(False, "no FTP control connection in this capture")
        return rep.errors(summary.errors).section("Notes", notes).render()
    severity, text = st.verdict(findings, high="FTP servers attacked, or data taken out", medium="FTP activity to review", low="minor FTP faults")
    rep.headline(severity, text, st.join([
        st.plural(summary.session_count, "session"),
        f"{st.plural(len(summary.client_counts), 'client')} -> {st.plural(len({row.address for row in summary.servers}), 'server')}",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    moved = [move for move in summary.transfers if move.result != "refused"]
    rep.scope(st.join([
        f"{st.plural(summary.ftp_packets, 'packet')} with commands or replies",
        st.plural(len(moved), "file") + " moved" if moved else "no file moved",
        f"{st.size(summary.data_bytes)} of data captured" if summary.data_bytes else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Logons", st.table(
        ["First", "Client", "Server", "Account", "Logon", "Sessions", "Passwords", "Downloads", "Uploads", "Listings", "Program"] + (
            ["Last"] if st.verbose() else []),
        [[st.ts(row.first_seen), row.client, _place(row.server, row.server_port), row.account or "-", _logon(row), st.count(row.session_count),
          st.count(row.attempt_count) if row.attempt_count > row.session_count else "-", _volume(row.download_count, row.download_bytes),
          _volume(row.upload_count, row.upload_bytes), st.count(row.listing_count) if row.listing_count else "-", st.several(row.programs)]
         + ([st.ts(row.last_seen)] if st.verbose() else []) for row in summary.logons],
        align="lllllrrrrrl", noun="logon", spare=("Passwords", "Downloads", "Uploads", "Listings", "Program"), keep=("Account",),
    ))
    several = len({(row.client, row.server) for row in summary.logons}) > 1  # else the logons name them
    rep.section("Files moved", st.table(
        ["Time", "Direction", "File", "Size", "Captured", "Result", "Client", "Server"] + (["Packet", "Data from", "Data until"] if st.verbose() else []),
        [[st.ts(move.ts), st.caution(move.direction) if move.direction == "upload" else move.direction, _path(move.path), _size(move),
          _captured(move), _result(move), move.client if several else "-", move.server if several else "-"]
         + ([st.count(move.packet), st.ts(move.first_seen), st.ts(move.last_seen)] if st.verbose() else []) for move in summary.transfers],
        align="lllrrllllr" if st.verbose() else "lllrrlll", noun="file", spare=("Captured", "Client", "Server"), keep=("File",),
    ))
    rep.section("Directory listings", st.table(
        ["Time", "Server", "Directory", "Entries", "What it holds"],
        [[st.ts(row.ts), row.server, row.directory, "-" if row.entry_count is None else st.count(row.entry_count),
          st.listing(row.entries, 12) or ("nothing" if row.entry_count == 0 else "refused" if row.result == "refused" else "its data is not in the capture")]
         for row in summary.listings],
        align="lllrl", noun="listing",
    ))
    rep.section("Changes on the servers", st.table(
        ["Time", "Packet", "Client", "Server", "What", "Detail", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), row.client, row.server, row.action, row.detail, row.outcome] for row in summary.changes],
        align="lrlllll", noun="change", keep=("What",),
    ))
    rep.section("Commands refused", st.table(
        ["First", "Client", "Server", "Command", "Reply", "Times"],
        [[st.ts(row.first_seen), row.client, row.server, row.command, row.reply, st.count(row.count)] for row in summary.refusals],
        align="lllllr", noun="command",
    ))
    rep.section("Servers", st.table(
        ["Server", "Greeting", "System", "TLS", "Sessions", "Clients"],
        [[f"{row.address}:{row.port}", row.greeting or "-", row.system or "-", row.tls or "-", st.count(row.session_count), st.several(row.clients)]
         for row in summary.servers],
        align="llllrl", noun="server", spare=("System", "TLS"), below={"System": ()},
    ))
    rep.section("Notes", notes)
    rep.section("Commands", st.kv([
        counter_line("Commands", summary.command_counts, None), counter_line("Replies", summary.reply_counts, None),
        ("Packets", f"{st.count(summary.total_packets)} in the capture"),
    ]), detail=True)
    host = st.focus_host(findings, exclude=[row.address for row in summary.servers]) or st.focus_host(findings)
    rep.chain(
        ("--files", "the files, with their hashes") if any(move.captured for move in moved) else None,
        ("--creds", "the passwords, and what they are worth") if any(row.attempt_count for row in summary.logons) else None,
        (f"--hostdetails -ip {host}", "the client behind the finding") if host else None,
        (f"--timeline -ip {host}", "what it did before and after") if host else None,
    )
    return rep.render()
