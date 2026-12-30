"""--smb: who logged on to which server (account, workstation, dialect,
signing, encryption), the shares opened, and what was done with files and
named pipes; servers, clients, conversations and messages are -v."""

from __future__ import annotations

from collections import Counter
from typing import Callable, Optional, Sequence

from ..smb import ARCHIVE_EXTS, PROGRAM_EXTS, SmbSummary, is_disk_admin_share
from . import _style as st
from ._common import _redact_in_text
from ._kv import counter_line, findings_for

_SPNEGO_HINTS = {"not_defined_in_rfc4178", "$not_defined_in_rfc4178", "please_ignore"}
_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.@$ ")


def _plausible(name: object) -> bool:
    """A user, domain or host name read from the payload rather than an
    accident of string carving: 3-64 characters from the name alphabet with
    at least two letters, and not SPNEGO's fixed "not_defined_in_RFC4178@
    please_ignore" hint."""
    text = str(name or "").strip()
    if not 3 <= len(text) <= 64 or text.lower() in _SPNEGO_HINTS:
        return False
    return all(ch in _NAME_CHARS for ch in text) and sum(ch.isalpha() for ch in text) >= 2


def _plausible_counts(counter: object) -> Counter:
    return Counter({k: v for k, v in dict(counter or {}).items() if _plausible(k)})


def _yes_no(value: object) -> str:
    return "-" if value is None else ("yes" if value else "no")


def _signing(sess: object) -> str:
    signed, unsigned = getattr(sess, "signed_packets", 0), getattr(sess, "unsigned_packets", 0)
    used = "mixed" if signed and unsigned else "yes" if signed else "no" if unsigned else "-"
    required = getattr(sess, "signing_required", None)
    text = f"{'required' if required else 'optional' if required is not None else '?'}/{used}"
    return st.caution(text) if used in ("no", "mixed") and not required else text


def _share_name(share: object) -> str:
    """``ADMIN$`` of ``\\\\server\\ADMIN$``: the flow beside it names the server."""
    return str(share or "-").rstrip("\\").rpartition("\\")[2]


def _on_pipe(item: object) -> bool:
    return _share_name(getattr(item, "share", "")).upper() == "IPC$"


def _pipe_rows(summary: SmbSummary) -> list[list[object]]:
    """Named pipes (opens on IPC$) per pipe and flow: what the client did
    and the bytes it moved."""
    pipes: dict[tuple, dict] = {}
    for item in filter(_on_pipe, summary.files):
        entry = pipes.setdefault((item.filename, item.client_ip or "-", item.server_ip or "-"),
                                 {"actions": Counter(), "bytes": 0, "first": item.ts or None})
        entry["actions"][item.action or "Op"] += item.count
        entry["bytes"] += int(item.size or 0)
    return [[st.ts(e["first"]), _redact_in_text(name), ", ".join(f"{a} ×{n}" for a, n in e["actions"].items()),
             st.size(e["bytes"]) if e["bytes"] else "-", st.flow(client, server)]
            for (name, client, server), e in pipes.items()]


def _kind(name: str) -> str:
    return "program" if name.lower().endswith(PROGRAM_EXTS) else "archive" if name.lower().endswith(ARCHIVE_EXTS) else "-"


def _file_rows(summary: SmbSummary) -> list[list[object]]:
    """File operations aggregated per (file, share, client, server): the
    actions, bytes and window; unnamed operations per (action, share, flow)."""
    known: dict[tuple, dict] = {}
    unknown: dict[tuple, dict] = {}
    for item in summary.files:
        if _on_pipe(item):
            continue
        name = item.filename or ""
        is_unknown = not name or name.lower().startswith("(unknown") or name.lower() in {"-", "unknown"}
        share = item.share or "-"
        key = ((item.action or "Op"), share, item.client_ip or "-", item.server_ip or "-") if is_unknown else \
            (name, share, item.client_ip or "-", item.server_ip or "-")
        table = unknown if is_unknown else known
        entry = table.setdefault(key, {"actions": Counter(), "bytes": 0, "first": None, "last": None, "ids": set(), "n": 0})
        entry["actions"][item.action or "Op"] += item.count
        entry["n"] += item.count
        entry["bytes"] += int(item.size or 0)
        if item.file_id:
            entry["ids"].add(item.file_id)
        ts = item.ts or None
        if ts:
            entry["first"] = ts if entry["first"] is None else min(entry["first"], ts)
            entry["last"] = max(entry["last"] or 0.0, ts, item.last_ts)
    rows = []
    verbose = st.verbose()
    for (name, share, client, server), e in sorted(known.items(), key=lambda kv: (kv[1]["bytes"], kv[1]["n"]), reverse=True):
        activity = ", ".join(f"{a} ×{n}" for a, n in e["actions"].items())
        rows.append([st.ts(e["first"]), _redact_in_text(name),
                     (st.caution if is_disk_admin_share(share) else str)(_redact_in_text(_share_name(share))), activity,
                     st.size(e["bytes"]) if e["bytes"] else "-", st.flow(client, server),
                     _kind(name)]
                    + ([st.ts(e["last"]), ", ".join(sorted(e["ids"])) or "-"] if verbose else []))
    for (action, share, client, server), e in sorted(unknown.items(), key=lambda kv: (kv[1]["bytes"], kv[1]["n"]), reverse=True):
        rows.append([st.ts(e["first"]), st.dim("(unnamed)"), _redact_in_text(_share_name(share)), f"{action} ×{e['n']}",
                     st.size(e["bytes"]) if e["bytes"] else "-", st.flow(client, server), "-"]
                    + ([st.ts(e["last"]), ", ".join(sorted(e["ids"])) or "-"] if verbose else []))
    return rows


def _end(conv: object, role: str) -> str:
    ip, port = getattr(conv, f"{role}_ip", "?"), getattr(conv, f"{role}_port", None)
    return f"{ip}:{port}" if port not in (None, "") else str(ip)


def session_table(
    conversations: Sequence[object],
    extra_cols: Sequence[tuple[str, Callable[[object], object]]] = (),
    *,
    max_rows: Optional[int] = 10,
) -> list[str]:
    """Sessions, largest first: client, server, start, duration, packets,
    bytes and protocol extras; -v adds the end time and bytes per direction."""
    verbose = st.verbose()
    # An extra column with no value in any row is noise.
    extra_cols = [(label, fn) for label, fn in extra_cols
                  if any(str(fn(c)).strip() not in ("", "-") for c in conversations)]
    header = (["Client", "Server", "Start"] + (["End"] if verbose else []) + ["Duration", "Packets", "Bytes"]
              + (["C -> S", "S -> C"] if verbose else []) + [label for label, _ in extra_cols])
    rows = []
    for c in sorted(conversations, key=lambda c: (getattr(c, "bytes", 0) or 0, getattr(c, "packets", 0) or 0), reverse=True):
        first, last = getattr(c, "first_seen", None), getattr(c, "last_seen", None)
        dur = max(0.0, last - first) if first is not None and last is not None else None
        rows.append(
            [_end(c, "client"), _end(c, "server"), st.ts(first)]
            + ([st.ts(last)] if verbose else [])
            + [st.duration(dur) if dur is not None else "-", st.count(getattr(c, "packets", 0)), st.size(getattr(c, "bytes", 0))]
            + ([st.size(getattr(c, "client_bytes", 0)), st.size(getattr(c, "server_bytes", 0))] if verbose else [])
            + [fn(c) for _, fn in extra_cols]
        )
    align = "lll" + ("l" if verbose else "") + "lrr" + ("rr" if verbose else "") + "l" * len(extra_cols)
    return st.table(header, rows, align=align, max_rows=max_rows, noun="session")


def render_smb_summary(summary: SmbSummary, verbose: bool = False) -> str:
    rep = st.Report("SMB", summary.path)
    findings = findings_for(summary)
    if not summary.smb_packets and not st.material(findings):
        return rep.absent("SMB traffic", summary.errors)
    severity, text = st.verdict(findings, high="an attack on a server or its shares", medium="SMB activity to review", low="weak settings or refused requests")
    signed, unsigned = getattr(summary, "signed_packets", 0), getattr(summary, "unsigned_packets", 0)
    rep.headline(severity, text, st.join([
        f"{st.plural(summary.smb_packets, 'SMB packet')}",
        ", ".join(f"{st.plural(v, 'message')} of {k}" for k, v in summary.versions.items()),
        f"{st.count(signed)} signed / {st.count(unsigned)} unsigned" if (signed or unsigned) else "",
    ]))
    rep.scope(st.join([f"{st.plural(len(summary.clients), 'client')} -> {st.plural(len(summary.servers), 'server')}",
                       st.plural(len(summary.sessions), "session"),
                       "port " + ", ".join(str(p) for p, _ in summary.smb_ports.most_common(3)) if getattr(summary, "smb_ports", None) else ""]))
    if summary.encrypted_packets:
        rep.scope(f"{st.plural(summary.encrypted_packets, 'message')} encrypted: their files and accounts can't be read")
    rep.errors(summary.errors)
    rep.findings(findings)

    # A session without its own account (NTLM AUTHENTICATE) inherits the
    # client's when the client only ever showed one plausible name; domains
    # and workstations carved from strings are not inherited.
    one_user = {c.ip: next(iter(c.usernames)) for c in summary.clients
                if len(c.usernames) == 1 and _plausible(next(iter(c.usernames)))}

    def _account(sess: object) -> str:
        user = sess.username or one_user.get(sess.client_ip) or ""
        domain = sess.domain or ""
        if not user:
            return "-"
        text = f"{domain}\\{user}" if domain else str(user)
        return _redact_in_text(text) + (st.caution(" (guest)") if getattr(sess, "is_guest", False) else "")

    verbose_view = st.verbose()
    session_rows = []
    for sess in sorted(summary.sessions, key=lambda s: s.start_ts or 0.0):
        dur = max(0.0, sess.last_seen - sess.start_ts) if sess.start_ts and sess.last_seen else None
        session_rows.append(
            [st.ts(sess.start_ts or None), st.flow(sess.client_ip, sess.server_ip), _account(sess),
             _redact_in_text(str(sess.workstation or "-")), sess.auth_type or "-",
             sess.smb_version or "-", _signing(sess), "yes" if getattr(sess, "encrypted", False) else "no"]
            + ([sess.session_id if sess.session_id is not None else "-", _yes_no(sess.encryption_required),
                st.count(sess.packets), st.size(sess.bytes) if sess.bytes else "-", st.ts(sess.last_seen or None),
                st.duration(dur) if dur is not None else "-"] if verbose_view else []))
    rep.section("Sessions", st.table(
        ["Start", "Flow", "Account", "Workstation", "Auth", "Dialect", "Signing req/used", "Encrypted"]
        + (["Session ID", "Encrypt req", "Packets", "Bytes", "Last seen", "Duration"] if verbose_view else []),
        session_rows, max_rows=10, noun="session",
    ))
    refused = any(s.refused for s in summary.shares)
    rep.section("Shares", st.table(
        ["Server", "Share", "Connects"] + (["Refused"] if refused else []) + ["Type"],
        [[s.server_ip, _redact_in_text(str(s.name)), st.count(s.connect_count)] + ([st.count(s.refused)] if refused else [])
         + [st.caution("admin") if s.is_admin else "pipes" if _share_name(s.name).upper() == "IPC$" else "normal"]
         for s in sorted(summary.shares, key=lambda s: (not s.is_admin, -s.connect_count))],
        align="llrrl" if refused else "llrl", max_rows=12, noun="share",
    ))
    rep.section("Files", st.table(
        ["First seen", "File", "Share", "Activity", "Bytes", "Flow", "Kind"] + (["Last seen", "File IDs"] if verbose_view else []),
        _file_rows(summary), align="llllrll", widths=(None, 60, 30, 40), max_rows=12, noun="file", spare=("Kind",),
    ))
    pipe_rows = _pipe_rows(summary)
    rep.section("Named pipes", st.table(["First seen", "Pipe", "Activity", "Bytes", "Flow"], pipe_rows, align="lllrl",
                                        widths=(None, 60, 40), max_rows=st.TOP_ROWS, noun="pipe"))
    hosts: Counter[str] = Counter(str(s.workstation) for s in summary.sessions if getattr(s, "workstation", None))
    rep.section("Accounts", st.kv([
        ("Users", st.top(_plausible_counts(summary.observed_users), 10,
                         fmt=lambda k, v: f"{_redact_in_text(str(k))} ({st.count(v)})")),
        ("Domains", st.top(_plausible_counts(summary.observed_domains), 6,
                           fmt=lambda k, v: f"{_redact_in_text(str(k))} ({st.count(v)})")),
        ("Workstations", st.top(hosts, 8, fmt=lambda k, v: f"{_redact_in_text(str(k))} ({st.count(v)})")),
    ]))
    rep.section("Protocol", st.kv([counter_line("Status codes", summary.error_codes, 6),
                                   counter_line("Requests", summary.requests, 8)]))

    # ---- reference (-v) --------------------------------------------------
    cmds = sorted(set(summary.requests) | set(summary.responses),
                  key=lambda c: (-(summary.requests.get(c, 0) + summary.responses.get(c, 0)), str(c)))
    rep.section("Requests and responses", st.table(
        ["Command", "Requests", "Responses"],
        [[c, st.count(summary.requests.get(c, 0)), st.count(summary.responses.get(c, 0))] for c in cmds],
        align="lrr", max_rows=None,
    ), detail=True)
    rep.section("Conversations", session_table(summary.conversations, [
        ("Requests", lambda c: getattr(c, "requests", 0)), ("Responses", lambda c: getattr(c, "responses", 0))], max_rows=None),
        detail=True)
    rep.section("Servers", st.table(
        ["Server", "Dialects", "Signing required", "Shares", "Capabilities"],
        [[s.ip, ", ".join(sorted(s.dialects)) or "-", _yes_no(s.signing_required),
          ", ".join(_redact_in_text(str(x)) for x in sorted(s.shares)) or "-", ", ".join(sorted(s.capabilities)) or "-"]
         for s in summary.servers], max_rows=None,
    ), detail=True)
    rep.section("Clients", st.table(
        ["Client", "Dialects", "Client GUID", "Users", "Domains"],
        [[c.ip, ", ".join(sorted(c.dialects)) or "-", c.client_guid or "-",
          ", ".join(_redact_in_text(str(u)) for u in sorted(c.usernames)) or "-",
          ", ".join(_redact_in_text(str(d)) for d in sorted(c.domains)) or "-"] for c in summary.clients],
        max_rows=None,
    ), detail=True)
    rep.section("Traffic", st.kv([
        ("Packets", f"{st.count(summary.total_packets)} total · {st.count(summary.smb_packets)} SMB"),
        counter_line("Ports", getattr(summary, "smb_ports", None), None),
        counter_line("Top clients", summary.top_clients, None),
        counter_line("Top servers", summary.top_servers, None),
    ]), detail=True)

    # SMB carries the files, the pipes' RPC calls and the logons; each has
    # its own report.
    host = st.focus_host(findings)
    rep.chain(
        ("--files", "the files these sessions moved, hashed and extractable") if summary.files else None,
        ("--rpc", "the DCE/RPC calls over the named pipes") if pipe_rows else None,
        (f"--hostdetails -ip {host}", "the client behind the finding") if host else None,
        ("--ntlm", "the NTLM logons and their crackable hashes")
        if any("NTLM" in str(getattr(s, "auth_type", "") or "").upper() for s in summary.sessions) else None,
    )
    return rep.render()
