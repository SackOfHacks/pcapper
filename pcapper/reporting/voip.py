"""Rendered output for calls over IP: what speaks against somebody, the calls
and how each ended, which phone is registered where, the sound, keys and texts
that went with them, and what each host says it is."""

from __future__ import annotations

from collections import Counter

from ..utils import plural
from ..voip import RtpStream, VoipCall, VoipSummary
from . import _style as st
from ._kv import findings_for

_LINE = st.LINE_WIDTH - 4
_WAV_CODECS = ("PCMU", "PCMA")


def _result(call: VoipCall) -> str:
    return st.good(call.result) if call.result == "answered" else st.bad(call.result) if "refused" in call.result else call.result


def _call_table(calls: list[VoipCall]) -> list[str]:
    return st.table(
        ["Time", "From", "To", "Result", "Talk", "Logon", "Protocol", "Keys"],
        [[st.ts(call.first_seen), call.from_user or "-", call.to_user or "-", _result(call),
          st.duration(call.talk_seconds) if call.talk_seconds is not None else "-",
          call.logon or "-", call.protocol, call.digits or "-"] for call in calls],
        align="llllr", noun="call", spare=("Talk", "Logon", "Keys"), widths=(None, 40, 40, None, None, None, None, 32),
        beneath=[st.cut(st.join([f"packet {call.packet:,}", st.flow(call.caller, call.callee), call.program,
                                 f"id {call.call_id}" if call.call_id and st.verbose() else ""]),
                        None if st.verbose() else _LINE) for call in calls],
    )


def _sound_table(streams: list[RtpStream], calls: dict[str, VoipCall]) -> list[str]:
    def about(row: RtpStream) -> str:
        if call := calls.get(row.call_id):
            return f"{call.from_user or call.caller} → {call.to_user or call.callee}"
        return "announced, call not captured" if row.call_id else "none announced it"

    return st.table(
        ["Start", "Flow", "Codec", "Length", "Packets", "Lost", "Jitter", "Call"],
        [[st.ts(row.first_seen), st.flow(f"{row.src_ip}:{row.src_port}", f"{row.dst_ip}:{row.dst_port}"),
          row.codec + (" in SRTP" if row.encrypted else ""),
          st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0)), st.count(row.packet_count),
          st.count(row.lost_count) if row.lost_count else "-",
          f"{row.jitter_ms:.1f} ms", about(row)] for row in streams],
        align="lllrrrrl", noun="stream", spare=("Lost",), below={"Call": [about(row) for row in streams]},
        beneath=[row.audio_path for row in streams],
    )


def render_voip_summary(summary: VoipSummary, verbose: bool = False) -> str:
    rep = st.Report("VoIP", summary.path)
    findings = findings_for(summary)
    if not summary.protocols:
        return rep.absent("calls over IP (SIP, Skinny, IAX2, H.323, MGCP, MEGACO, RTP)", summary.errors)
    severity, text = st.verdict(findings, high="calls to investigate", medium="calls to review")
    first, last = summary.first_seen, summary.last_seen
    rep.headline(severity, text, st.join([
        plural(len(summary.calls), "call") if summary.calls else "no calls",
        plural(len(summary.registrations), "registration") if summary.registrations else "",
        f"{plural(len(summary.streams), 'stream')} of sound" if summary.streams else "",
        st.duration(last - first) if first is not None and last is not None else "", st.ts_range(first, last) if first is not None else "",
    ]))
    rep.scope(st.join([
        f"Messages: {st.top(summary.protocols, 6)}",
        f"calls {st.top(Counter(call.result for call in summary.calls), 4)}" if len(summary.calls) > 1 else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Calls", _call_table(summary.calls))
    rep.section("Registrations", st.table(
        ["Account", "Phone", "Server", "Protocol", "Accepted", "Refused", "Unanswered", "Program"],
        [[row.account or "-", row.client, row.server, row.protocol, st.count(row.accepted_count),
          st.bad(st.count(row.refused_count)) if row.refused_count else "-",
          st.count(row.unanswered_count) if row.unanswered_count else "-", row.program or "-"] for row in summary.registrations],
        align="llllrrrl", noun="registration", spare=("Refused", "Unanswered", "Program"), keep=("Account",),
    ))
    rep.section("Sound", _sound_table(summary.streams, {call.call_id: call for call in summary.calls if call.call_id}))
    rep.section("Keys pressed", st.table(
        ["Time", "Flow", "By", "Keys"], [[st.ts(row.ts), st.flow(row.src, row.dst), row.carrier, row.digits] for row in summary.digits], noun="row",
        keep=("Keys",)))
    rep.section("Text messages", st.table(
        ["Time", "From", "To", "Text"], [[st.ts(row.ts), row.from_user or row.src, row.to_user or row.dst, row.text] for row in summary.texts],
        noun="message"))
    rep.section("Phone settings", st.table(
        ["Packet", "Phone", "Server", "By", "File", "What it is"],
        [[st.count(row.packet), row.client, row.server, row.protocol, row.name, row.kind] for row in summary.phone_configs], align="r", noun="file"))
    rep.section("Hosts", st.table(
        ["Host", "Speaks", "Messages", "Program", "Names"],
        [[row.address, ", ".join(name for name, _n in row.protocols.most_common()), st.count(row.message_count), st.several(row.programs) or "-",
          st.listing([name for name, _n in row.names.most_common()], 4) or "-"] for row in summary.hosts],
        align="llr", noun="host", spare=("Program", "Names"),
    ))
    rep.section("Public addresses", st.table(
        ["Host", "Seen from outside as", "Answers"], [[host, seen, st.count(n)] for (host, seen), n in summary.public_addresses.most_common()],
        align="llr", noun="address"))
    rep.section("Sound offered", st.table(
        ["Kind", "Profile", "Endpoint", "Direction", "Codecs", "Keys"],
        [[row.media_type, row.transport, f"{row.address}:{row.port}" if row.port else "refused", row.direction, ", ".join(row.codecs) or "-",
          "sent in clear" if row.cleartext_keys else "by DTLS" if row.dtls_fingerprint else "-"] for row in summary.media],
        max_rows=None, spare=("Keys",),
    ), detail=True)
    host = st.focus_host(findings)
    writable = any(row.codec.upper().startswith(_WAV_CODECS) and not row.encrypted for row in summary.streams)
    rep.chain(
        ("--voip-out calls/", "writes the sound of the calls as WAV") if writable and not summary.extracted_audio else None,
        ("--creds", "the logons, and the keys of encrypted sound" if any(row.cleartext_keys for row in summary.media)
         else "the logons that can be guessed offline")
        if summary.credentials or any(row.cleartext_keys for row in summary.media) else None,
        (f"--timeline -ip {host}", "what else this host did") if host else None,
    )
    return rep.render()
