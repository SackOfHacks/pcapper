"""Rendered output for certificates: what is wrong with those that TLS
handshakes showed and who went on regardless; then every certificate with its
owner, issuer, validity and hashes."""

from __future__ import annotations

from collections import Counter
from typing import List

from ..certificates import CertificateInfo, CertificateSummary
from . import _style as st
from ._common import _redact_in_text
from ._kv import counter_line, findings_for


def _hashes(row: CertificateInfo) -> str:
    # SHA-1 is what most blocklists of certificates go by, SHA-256 what Zeek logs.
    return f"sha1   {row.sha1}\nsha256 {row.sha256}"


def _notes(row: CertificateInfo) -> str:
    return st.caution(", ".join(row.flags)) if row.flags else ""


def _key(row: CertificateInfo) -> str:
    return f"{row.pubkey_type} {row.pubkey_size or ''}".strip() or "-"


def _table(rows: List[CertificateInfo], shown_by: str, noun: str) -> List[str]:
    client = shown_by == "Client"
    head = [shown_by, "Inside", "Issued to", "Issued by", "Valid until", "Sessions", "Notes"]
    more = ["Key", "Asked for", "Valid from", "Serial", "Signature", "Names", "Servers" if client else "Clients", "First", "Last"]
    return st.table(
        head + (more if st.verbose() else []),
        [[st.several(row.clients if client else row.servers), {"DTLS": "UDP", "TLS": "-"}.get(row.transport, row.transport),
          _redact_in_text(row.holder), st.caution("itself") if "self-signed" in row.flags else _redact_in_text(row.authority) or "-",
          row.not_after[:10] or "-", st.count(row.session_count), _notes(row)]
         + ([_key(row), st.top(row.names, None) or "-", row.not_before[:10] or "-", row.serial or "-", row.sig_algo or "-",
             _redact_in_text(row.san) or "-", st.top(row.servers if client else row.clients, None), st.ts(row.first_seen), st.ts(row.last_seen)]
            if st.verbose() else [])
         for row in rows],
        align="lllllr", widths=(None, None, 34, 30), max_rows=12, noun=noun, beneath=[_hashes(row) for row in rows],
        spare=("Inside", "Notes"),
    )


def render_certificates_summary(summary: CertificateSummary) -> str:
    rep = st.Report("Certificates", summary.path)
    hidden = f"{st.plural(summary.hidden, 'session')} of TLS 1.3, which encrypts them" if summary.hidden else ""
    if not summary.artifacts:
        return rep.absent("certificate" + (f" to be seen: {hidden}" if hidden else ""), summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="a client went on without a certificate it could trust", medium="certificates to review",
                                low="minor certificate faults")
    own = [row for row in summary.artifacts if row.role == "server"]
    clients = [row for row in summary.artifacts if row.role == "client"]
    rep.headline(severity, text, st.join([
        st.plural(len(own), "server certificate"), st.plural(len(clients), "client certificate") if clients else "",
        f"shown in {st.plural(summary.sessions, 'session')}", st.plural(len(summary.issuers), "issuer"),
    ]))
    rep.scope(st.join([
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "", f"not visible in {hidden}" if hidden else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Server certificates", _table(own, "Server", "certificate"))
    rep.section("Client certificates", _table(clients, "Client", "certificate"))
    rep.section("Issuers", st.table(
        ["Issued by", "Certificates"], [[_redact_in_text(name), st.count(n)] for name, n in summary.issuers.most_common()],
        align="lr", widths=(80,), max_rows=8, noun="issuer",
    ))

    # ---- reference (-v) --------------------------------------------------
    rep.section("Authorities sent along", _table([row for row in summary.artifacts if row.role == "authority"], "Server", "authority"),
                detail=True)
    rep.section("Counters", st.kv([
        counter_line("Keys", Counter(_key(row) for row in own + clients), None),
        counter_line("Signatures", Counter(row.sig_algo or "-" for row in own + clients), None),
        counter_line("Notes", Counter(flag for row in own + clients for flag in row.flags), None),
    ]), detail=True)

    host = st.focus_host(findings)
    material = any(st.sev_rank(f.severity) >= 2 for f in findings)
    rep.chain(
        (f"--hostdetails -ip {host}", "the client that went on") if host and material else None,
        (f"--tls -ip {host}", "its TLS sessions") if host and material else ("--tls", "the sessions, versions and server names"),
        ("--beacon", "whether it comes back on a schedule") if material else None,
        ("--files -v", "the certificates as files, to extract"),
    )
    return rep.render()
