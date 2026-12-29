"""Rendered output for mail: what speaks against a message or its sender, the
mails with their outcome and the servers they passed, the files and links in
them, who logged on, and which host sends to how many servers."""

from __future__ import annotations

from collections import Counter

from ..email import NOT_SENT, EmailSummary, MailMessage
from ..utils import plural, some
from . import _style as st
from ._kv import findings_for

_LINE = st.LINE_WIDTH - 4


def _to(mail: MailMessage) -> str:
    if len(mail.recipients) > 1:
        return f"{mail.recipients[0]} +{len(mail.recipients) - 1}"
    return mail.to or next(iter(mail.recipients), "") or next((text.partition(" (")[0] for text in mail.refused), "") or "-"


def _beneath(mail: MailMessage) -> str:
    """Where it went, and what else the message says of itself."""
    src, dst = mail.flow
    ends = (f"{src}:{mail.port}", dst) if mail.fetched else (src, f"{dst}:{mail.port}")
    about = [f"packet {mail.packet:,}", st.flow(*ends), f"id {mail.message_id}" if mail.message_id else "",
             f"via {' → '.join(mail.passed)}" if mail.passed else ""]
    lines = [st.cut(st.join(about), _LINE)]
    if st.verbose():
        lines += [
            st.join([f"written {mail.date}" if mail.date else "", f"with {mail.program}" if mail.program else "",
                     st.size(mail.size_bytes) if mail.size_bytes else "",
                     "" if mail.whole else "part of it is not in the capture"]),
            st.join([f"handed in by {mail.envelope_from}" if mail.envelope_from else "", f"answers go to {mail.reply_to}" if mail.reply_to else "",
                     ", ".join(f"{name} {result}" for name, result in mail.checks.items())]),
            *(f"not taken: {text}" for text in mail.refused)]
    return "\n".join(line for line in lines if line)


def _mail_table(mails: list[MailMessage]) -> list[str]:
    ordered = sorted(mails, key=lambda mail: (not mail.problems, mail.outcome == NOT_SENT, mail.ts or 0.0, mail.packet))
    return st.table(
        ["Time", "From", "To", "Subject", "Files", "Outcome"],
        [[st.ts(mail.ts), (st.bad if mail.problems else str)(mail.sender or mail.envelope_from or "-"), _to(mail), mail.subject or "-",
          st.count(len(mail.attachments)) if mail.attachments else "-", mail.outcome] for mail in ordered],
        align="llllrl", noun="mail", beneath=[_beneath(mail) for mail in ordered], spare=("Files",), widths=(None, 60, 60, 60, None, 60),
    )


def render_email_summary(summary: EmailSummary, verbose: bool = False) -> str:
    rep = st.Report("Email", summary.path)
    findings = findings_for(summary)
    if not summary.connections:
        return rep.absent("mail (SMTP, POP3 or IMAP)", summary.errors)
    severity, text = st.verdict(findings, high="mail to investigate", medium="mail to review")
    mails = [mail for mail in summary.messages if mail.outcome != NOT_SENT]
    texts = sum(bool(mail.size_bytes) for mail in mails)
    first, last = summary.first_seen, summary.last_seen
    rep.headline(severity, text, st.join([
        plural(len(mails), "mail") + (f", {texts:,} with their text" if texts != len(mails) else "") if mails else "no mail in clear",
        ", ".join(f"{name} ({st.count(n)})" for name, n in Counter(row.protocol for row in summary.connections).most_common()),
        st.duration(last - first) if first is not None and last is not None else "", st.ts_range(first, last) if first is not None else "",
    ]))
    tls = sum(bool(row.tls) for row in summary.connections)
    rep.scope(st.join([
        f"{st.plural(len({row.client for row in summary.connections}), 'client')} -> "
        f"{st.plural(len({row.server for row in summary.connections}), 'server')}",
        st.plural(len(summary.connections), "connection") + (f", {st.count(tls)} inside TLS" if tls else ""),
        f"{plural(len(summary.messages) - len(mails), 'address', 'addresses')} asked for without sending" if len(mails) < len(summary.messages)
        else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Mails", _mail_table(mails))
    files: dict[tuple, list] = {}  # the same file from one host to another once
    for mail in sorted(mails, key=lambda mail: (not mail.problems, mail.packet)):
        for item in mail.attachments:
            files.setdefault((item.name, item.sha256, *mail.flow), [mail, item, 0])[2] += 1
    rep.section("Attachments", st.table(
        ["Packet", "Name", "Type", "Size", "Holds", "Mails", "Flow"],
        [[st.count(mail.packet), item.name, item.file_type, st.size(item.size_bytes), item.holds or "-", st.count(n), st.flow(*mail.flow)]
         for mail, item, n in files.values()],
        align="rllrlrl", noun="attachment", spare=("Holds",), widths=(None, 60, None, None, 40), below={"Mails": ()},
        beneath=[f"sha256 {item.sha256}" + ("" if item.whole else "  (part of the file: not an IOC)") for _mail, item, _n in files.values()],
    ))
    links = Counter(link for mail in mails for link in mail.links)
    where = {link: mail.packet for mail in reversed(mails) for link in mail.links}
    rep.section("Links", st.ranked(
        ["Link", "Mails", "First in packet"], [[link, st.count(n), st.count(where[link])] for link, n in links.most_common()], align="lrr",
        noun="link", widths=(90,)))
    rep.section("Logons", st.table(
        ["Time", "Client -> server", "Protocol", "Account", "How", "Outcome"],
        [[st.ts(row.ts), st.flow(row.client, f"{row.server}:{row.port}"), row.protocol, row.account or "-", row.mechanism, row.outcome]
         for row in summary.logons],
        noun="logon", keep=("Account",),
    ))
    clients: dict[tuple[str, str], list] = {}
    for row in summary.connections:
        clients.setdefault((row.client, row.protocol), []).append(row)
    sent = Counter((mail.client, mail.protocol) for mail in mails)
    refused = Counter((mail.client, mail.protocol) for mail in mails if mail.outcome.startswith("refused"))
    rep.section("Clients", st.table(
        ["Client", "Protocol", "Servers", "Connections", "In TLS", "Mails", "Refused", "Calls itself"],
        [[client, protocol, st.several(Counter(row.server for row in rows)), st.count(len(rows)), sum(bool(row.tls) for row in rows) or "-",
          st.count(sent[(client, protocol)]), refused[(client, protocol)] or "-",
          some(dict.fromkeys(row.called for row in rows if row.called), 2) or "-"]
         for (client, protocol), rows in sorted(clients.items(), key=lambda pair: -len(pair[1]))],
        align="lllrrrrl", noun="client", spare=("In TLS", "Refused", "Calls itself"),
    ))
    rep.section("Connections", st.table(
        ["Start", "Client -> server", "Protocol", "TLS", "Mails", "Size", "Duration", "Greeting"],
        [[st.ts(row.first_seen), st.flow(row.client, f"{row.server}:{row.port}"), row.protocol, row.tls or "-", st.count(row.message_count),
          st.size(row.bytes),
          st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0)), row.greeting or "-"] for row in summary.connections],
        align="llllrrrl", max_rows=None,
    ), detail=True)
    host = st.focus_host(findings)
    rep.chain(
        (f'--files -extract "{next(iter(files))[0]}"', "writes the attachment to disk") if files else None,
        ("--creds", "the passwords of the logons") if summary.logons else None,
        (f"--timeline -ip {host}", "what else this host did") if host else None,
        ("--tls", "the mail servers behind TLS") if tls else None,
    )
    return rep.render()
