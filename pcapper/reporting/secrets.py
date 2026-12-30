"""Rendered output for --secrets: forged and unsigned web tokens and private keys,
then the tokens with what they say, and the values that were only encoded."""

from __future__ import annotations

from ..payloads import sealed_text, service_flow
from ..secrets import SecretsSummary, WebToken
from . import _style as st
from ._kv import findings_for


_MORE = ["Issued", "Good until", "Meant for", "Key", "Claims", "Digest"]


def _signed(token: WebToken) -> str:
    if token.encrypted:
        return f"encrypted, {token.algorithm}"
    return token.algorithm if token.signed else st.bad("not signed")


def _good_for(token: WebToken) -> str:
    """How long a token was still good when it was sent."""
    if token.encrypted:
        return "-"
    if token.expires is None or token.first_seen is None:
        return st.caution("no end")
    left = token.expires - token.first_seen
    return st.duration(left) if left > 0 else st.caution(f"over for {st.duration(-left)}")


def _answers(token: WebToken) -> str:
    return ", ".join(f"{code} ×{count:,}" if count > 1 else str(code) for code, count in token.answers.most_common(3)) or "-"


def render_secrets_summary(summary: SecretsSummary, *, verbose: bool = False) -> str:
    rep = st.Report("Secrets", summary.path)
    if not (summary.tokens or summary.values or summary.keys):
        return rep.absent("web tokens, private keys or encoded texts" + (f" outside of {sealed_text(summary.sealed)}" if summary.sealed else ""),
                          summary.errors)
    findings = findings_for(summary)
    forged = any("forged" in item.title for item in findings)
    severity, text = st.verdict(findings, high="a web token was forged" if forged else "a private key was given away",
                                medium="web tokens or keys to review")
    counted = [st.plural(len(summary.tokens), "web token") if summary.tokens else "", st.plural(len(summary.keys), "private key") if summary.keys
               else "",
               st.plural(len(summary.values), "encoded text") if summary.values else ""]
    rep.headline(severity if findings else False, text if findings else st.join(counted, ", "), st.join([
        st.join(counted, ", ") if findings else "", f"{st.plural(summary.total_packets, 'packet')} read"
        + (f", but for {sealed_text(summary.sealed)}" if summary.sealed else ""),
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Web tokens", st.table(
        ["For", "Issued by", "Signed", "Good for", "In", "Times", "Packet", "Flow", "Answered"] + (_MORE if st.verbose() else []),
        [[row.subject or "-", row.issuer.partition("://")[2] or row.issuer or "-", _signed(row), _good_for(row), row.place.replace(" header", "")
          or "-",
          st.count(row.count), st.count(row.packet) if row.packet else "-", service_flow(row.ends, row.from_server), _answers(row)]
         + ([st.ts(row.issued), st.ts(row.expires), row.audience or "-", row.key_id or "-", ", ".join(row.claims) or "-", row.digest] if st.verbose()
            else [])
         for row in summary.tokens],
        align="lllllrrll", noun="token", spare=("Packet", "Answered", "In"),
        beneath=["" if row.subject or st.verbose() or not row.claims else f"claims: {', '.join(row.claims)}" for row in summary.tokens],
    ))
    rep.section("Encoded texts", st.table(
        ["Text", "Encoded as", "In", "Times", "Packet", "Flow", "First"],
        [[row.text, row.encoding, row.place or "-", st.count(row.count), st.count(row.packet) if row.packet else "-",
          service_flow(row.ends, row.from_server),
          st.ts(row.first_seen)] for row in summary.values],
        align="lllrrll", noun="text", spare=("Packet", "In"),
    ))
    rep.chain(
        ("--creds", "the logons and tokens themselves, and whether they were accepted") if summary.tokens else None,
        ("--obfuscation", "encoded programs and commands"),
        ("--webrequests -search TEXT", "the requests that carried a value"),
    )
    return rep.render()
