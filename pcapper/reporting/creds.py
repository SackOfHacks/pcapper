"""Rendered output for credentials: what each login gave away and whether the
server took it, the hashes that can be guessed offline, tokens, and the
accounts that were only named; every hit is -v detail."""

from __future__ import annotations

from collections import Counter

from ..creds import CredentialSummary, Login, logins_of, token_name
from ..utils import output_redaction_enabled
from . import _style as st
from ._common import _redact_in_text
from ._kv import counter_line, findings_for

# Whose report shows the sessions behind the logins.
_FLAGS = {"FTP": "--ftp", "SMTP": "--email", "POP3": "--email", "IMAP": "--email", "HTTP": "--http", "LDAP": "--ldap", "TELNET": "--telnet",
          "SNMP": "--snmp", "RDP": "--rdp", "VNC": "--vnc", "KERBEROS": "--kerberos", "MQTT": "--mqtt", "SOCKS": "--socks", "SIP": "--voip"}


def _secret(value: str) -> str:
    return "[REDACTED]" if value and output_redaction_enabled() else value or "-"


def _seen(logins: list[Login]) -> list[str]:
    """How often it was sent, where that is more than the packets listed, and
    where to look: ``12, 40``."""
    listed = sorted({packet for login in logins for packet in login.packets})
    sent = sum(login.count for login in logins)
    most = None if st.verbose() else 3
    text = ", ".join(f"{packet:,}" for packet in listed[:most]) + (st.dim(f", +{len(listed) - 3:,}") if most and len(listed) > 3 else "")
    return [f"{sent:,}" if sent > max(1, len(listed)) else "-", text or "-"]


def _result(logins: list[Login]) -> str:
    """What the server answered; "ok" and "failed" where the protocol says."""
    outcomes: Counter[str] = Counter()
    for login in logins:
        outcomes.update(login.outcomes)
    parts = []
    for name, n in sorted(outcomes.items(), key=lambda item: (item[0] != "ok", item[0] != "failed", item[0])):
        if name:
            label = f"{name} ×{n:,}" if n > 1 else name
            parts.append(st.bad(label) if name == "ok" else label)
    return ", ".join(parts) or "-"


_ADVICE = (("one accepted", "a guessed password was accepted: change it"), ("guessing", "passwords tried, none accepted"),
           ("spraying", "passwords tried, none accepted"), ("Program logs on", "made-up logons: look at the program that sends them"),
           ("recovery tool", "stolen passwords: look at the host that sends them"))


def _advice(findings: list) -> str:
    """What the gravest finding asks for."""
    title = str(findings[0].title) if findings else ""
    return next((advice for words, advice in _ADVICE if words in title), "passwords exposed: change them")


def _flow(login: Login) -> str:
    return f"{login.client} -> {login.server}" + (f":{login.port}" if login.port else "") + (f" for {login.site}" if login.site else "")


def render_creds_summary(summary: CredentialSummary) -> str:
    rep = st.Report("Credentials", summary.path)
    logins = logins_of(summary.hits)
    findings = findings_for(summary)
    if not logins:
        return rep.absent("credentials", summary.errors)
    severity, text = st.verdict(
        findings, high=_advice(findings), medium="credentials exposed", low="nothing that opens a door by itself",
        clean="no password or hash among them")
    accounts = {login.account.lower() for login in logins if login.account}
    rep.headline(severity, text, st.join([
        st.plural(len(logins), "credential"), st.plural(len(accounts), "account") if accounts else "", f"{st.plural(summary.total_packets, 'packet')} scanned",
    ]))
    if summary.truncated:
        rep.note("CAPPED", f"the first {len(summary.hits):,} hits were kept")
    rep.errors(summary.errors)
    rep.findings(findings)

    def _of(material: str) -> list[Login]:
        return [login for login in logins if login.material == material]

    # Guesses that all failed are one row per account and server (a brute
    # force is hundreds of them); a login that worked keeps its own.
    refused: dict[tuple, list[Login]] = {}
    for login in _of("cleartext"):
        if login.refused:
            refused.setdefault((login.account, login.protocol, login.client, login.server), []).append(login)
    folded = {key for key, group in refused.items() if len(group) > 3}
    rows: list[tuple[tuple, list[object]]] = []
    for login in _of("cleartext"):
        if (login.account, login.protocol, login.client, login.server) in folded and login.refused:
            continue
        state = 0 if login.accepted else 2 if login.refused else 1
        rows.append(((state, -login.count, login.account.lower()), [
            login.account or "-", _secret(login.secret), login.protocol, _flow(login), _result([login]), *_seen([login])]))
    for key in folded:
        group = refused[key]
        rows.append(((2, -len(group), key[0].lower()), [
            key[0] or "-", st.dim(f"{len(group):,} tried"), key[1], _flow(group[0]), _result(group), *_seen(group)]))
    rep.section("Passwords", st.table(
        ["Account", "Password", "Service", "Client -> server", "Result", "Sent", "Packet"],
        [row for _rank, row in sorted(rows, key=lambda row: row[0])],
        align="lllllrl", widths=(30, 24, 14, None, 16, None, None), max_rows=25, noun="login", spare=("Account", "Result", "Sent"),
    ))

    hashes = _of("offline-guessable")
    whole = st.verbose() and not output_redaction_enabled()
    rep.section("Guessable offline", st.table(
        ["Account", "What", "hashcat -m", "Client -> server", "Result", "Sent", "Packet"],
        [[login.account or "-", login.kind.removesuffix(" Hash"),
          login.evidence.rpartition("hashcat -m ")[2].split()[0] if "hashcat -m " in login.evidence else "-", _flow(login), _result([login]),
          *_seen([login])] for login in hashes],
        align="llrllrl", widths=(30, 34, None, None, None, None, None), max_rows=15, noun="hash", spare=("Account", "hashcat -m", "Result", "Sent"),
        beneath=[login.secret if whole else "" for login in hashes],
    ) + ([st.dim("  -v prints each hash as hashcat takes it")] if any("hashcat -m" in login.evidence for login in hashes) and not whole else []))

    tokens = _of("session token")
    rep.section("Tokens and keys", st.table(
        ["What", "Value", "Account", "Client -> server", "Result", "Sent", "Packet"],
        [[token_name(login), _secret(login.secret), login.account or "-", _flow(login), _result([login]), *_seen([login])] for login in tokens],
        align="lllllrl", widths=(28, 34, 20, None, None, None, None), max_rows=10, noun="token", spare=("Account", "Result", "Sent"),
    ))
    named: dict[tuple, list[Login]] = {}
    for login in _of("account name"):
        named.setdefault((login.account, login.protocol, login.client), []).append(login)
    rep.section("Accounts without a password", st.table(
        ["Account", "Service", "Client -> server", "Sent", "Packet"],
        [[account, protocol, _flow(group[0]) + (st.dim(f" and {st.plural(len(group) - 1, 'more server')}") if len(group) > 1 else ""), *_seen(group)]
         for (account, protocol, _client), group in named.items()],
        align="lllrl", widths=(40, 16, None, None, None), max_rows=10, noun="account", spare=("Sent",),
    ))

    rep.section("Hits", st.table(
        ["Packet", "Time", "Flow", "Protocol", "Kind", "Account", "Secret", "Sent", "Result", "Evidence"],
        [[h.packet_number or "-", st.ts(h.ts), st.flow(*(f"{ip}:{port}" if port else ip or "-" for ip, port in (
            (h.src_ip, h.src_port), (h.dst_ip, h.dst_port)))), h.protocol, h.kind, h.username or "-", _secret(str(h.secret or "")), st.count(h.count),
          h.outcome or "-", _redact_in_text(str(h.evidence or "-"))] for h in summary.hits],
        align="rllllllrll", max_rows=None, noun="hit",
    ), detail=True)
    rep.section("Counts", st.kv([
        counter_line("Kinds", summary.kind_counts, None),
        counter_line("Accounts", summary.user_counts, None),
        counter_line("Protocols", Counter(login.protocol for login in logins), None),
    ]), detail=True)

    steps: list = []
    guesser = next((item for item in summary.detections if "guessing" in str(item["summary"]) or "spraying" in str(item["summary"])), None)
    if guesser:
        steps.append((f"--hostdetails -ip {guesser['src']}", "the host that guesses passwords"))
    order = {"cleartext": 0, "offline-guessable": 1, "session token": 2, "account name": 3}
    for login in sorted(logins, key=lambda login: (order[login.material], not login.accepted)):
        flag = "--ntlm" if login.kind.startswith(("NetNTLM", "NTLM")) else _FLAGS.get(login.protocol.upper())
        if flag and len(steps) < 4 and all(flag != step[0] for step in steps):
            steps.append((flag, "these logons in detail" if flag == "--ntlm" else f"the {login.protocol} sessions behind the logins"))
    rep.chain(*steps)
    return rep.render()
