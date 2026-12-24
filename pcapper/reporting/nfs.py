"""Rendered output for NFS: what each client did to which file, as which
uid, and whether the server allowed it, the findings first. A client's
AUTH_SYS machine name is its hostname, not a user. Procedures, status
codes, sessions and the paths seen are -v detail."""

from __future__ import annotations

import posixpath
from collections import Counter

from ..nfs import NfsFileOp, NfsSummary
from . import _style as st
from ._common import _conv_value
from ._kv import counter_line, findings_for, sessions

_REFUSED = {"ACCES", "PERM", "RPC_AUTH_ERROR", "ROFS"}


def _uid(uid: object) -> str:
    if uid is None:
        return "-"
    return st.caution("root") if uid == 0 else str(uid)


def _file(op: NfsFileOp) -> str:
    """The file, where a rename or link went (in the default view relative to
    the old name, so a cut column still shows the new extension), and what a
    call set or moved."""
    text = op.name
    if op.target:
        target = op.target
        if op.action != "SYMLINK" and not st.verbose() and posixpath.dirname(target) == posixpath.dirname(op.name):
            target = posixpath.basename(target)
        text = f"{text} -> {target}"
    extra = [op.detail] if op.detail else []
    if op.action in ("READ", "WRITE"):
        extra.append(st.size(op.bytes) + (f" in {op.calls} calls" if op.calls > 1 else ""))
    return text + (f" ({'; '.join(extra)})" if extra else "")


def _result(text: str) -> str:
    if not text:
        return st.dim("no reply")
    return st.caution(text) if text in _REFUSED else text


def render_nfs_summary(summary: NfsSummary) -> str:
    rep = st.Report("NFS", summary.path)
    findings = findings_for(summary, ot=False)
    if not summary.nfs_packets and not st.material(findings):
        return rep.absent("NFS traffic", summary.errors)
    severity, text = st.verdict(findings, high="NFS activity to investigate", medium="NFS activity to review")
    first = min((s.first_seen for s in summary.servers if s.first_seen), default=None)
    last = max((s.last_seen for s in summary.servers if s.last_seen), default=None)
    rep.headline(severity, text, st.join([
        f"{st.count(summary.nfs_packets)} NFS packets",
        st.plural(sum(summary.requests.values()), "call"),
        ", ".join(f"{k} ({v})" for k, v in summary.versions.most_common()) if summary.versions else "",
        st.ts_range(first, last) if first else "",
    ]))
    rep.scope(f"{st.plural(len(summary.clients), 'client')} -> {st.plural(len(summary.servers), 'server')}")
    if summary.errors:
        rep.section("Errors", [f"  {st.bad('!')} {e}" for e in summary.errors])
    rep.findings(findings)

    ops = sorted(summary.files, key=lambda o: (o.ts or 0.0))
    # A clock time when every operation falls on one date (the headline
    # gives it), and the file column gets what the others leave of the line.
    one_day = len({st.ts(o.ts)[:10] for o in ops if o.ts}) <= 1

    def _when(ts: object) -> str:
        text = st.ts(ts)
        return text[11:].rstrip("Z") if one_day and len(text) > 11 else text

    rows = [[_when(o.ts), o.client_ip, _uid(o.uid), o.action, _file(o), _result(o.result)] for o in ops]
    shown = rows[: st.DEFAULT_ROWS] if not st.verbose() else rows
    header = ["Time", "Client", "UID", "Action", "File", "Result"]
    others = sum(min(22, max([len(h)] + [st.visible_len(r[i]) for r in shown])) for i, h in enumerate(header) if i != 4)
    rep.section("File activity", st.table(
        header, rows, widths=(None, 22, None, None, max(30, st.LINE_WIDTH - others - 2 - 2 * 5), None),
        noun="file operation",
    ))
    changes = Counter(o.action for o in ops if o.action not in ("READ", "WRITE"))
    moved = {a: [o for o in ops if o.action == a] for a in ("READ", "WRITE")}
    rep.section("Activity", st.kv([
        ("Changes", ", ".join(f"{a} {n}" for a, n in changes.most_common())),
        *[(label, f"{st.plural(len(rows), 'file')}, {st.size(sum(o.bytes for o in rows))}")
          for label, rows in (("Reads", moved["READ"]), ("Writes", moved["WRITE"])) if rows],
        ("Refused", ", ".join(f"{k} ({v})" for k, v in summary.status_codes.most_common() if k in _REFUSED)),
    ]))

    calls: Counter[str] = Counter()
    clients_of: dict[str, set] = {}
    for conv in summary.conversations:
        calls[conv.client_ip] += int(conv.requests or 0)
        calls[conv.server_ip] += int(conv.requests or 0)
        clients_of.setdefault(conv.server_ip, set()).add(conv.client_ip)
    rep.section("Clients", st.table(
        ["Client", "Host (AUTH_SYS)", "UIDs", "Versions", "Calls"],
        [[c.ip, st.cut(", ".join(sorted(c.usernames)), 30) or "-",
          st.cut(", ".join("0 (root)" if u == 0 else str(u) for u in sorted(c.uids)), 30) or "-",
          ", ".join(sorted(c.versions)) or "-", st.count(calls[c.ip])]
         for c in sorted(summary.clients, key=lambda c: -calls[c.ip])],
        align="llllr", noun="client",
    ))
    rep.section("Servers", st.table(
        ["Server", "Versions", "Clients", "Calls", "Window"],
        [[s.ip, ", ".join(sorted(s.versions)) or "-", st.count(len(clients_of.get(s.ip, ()))),
          st.count(calls[s.ip]), st.ts_range(s.first_seen, s.last_seen)]
         for s in sorted(summary.servers, key=lambda s: -calls[s.ip])],
        align="llrrl", noun="server",
    ))

    all_cmds = sorted(set(summary.requests) | set(summary.responses))
    rep.section("Procedures", st.table(
        ["Procedure", "Requests", "Responses"],
        [[c, st.count(summary.requests.get(c, 0)), st.count(summary.responses.get(c, 0))] for c in all_cmds],
        align="lrr", max_rows=None,
    ) + st.kv([counter_line("Status codes", summary.status_codes, None)]), detail=True)
    rep.section("Sessions", sessions(summary.conversations, max_rows=None, extra_cols=[
        ("Requests", lambda c: _conv_value(c, "requests") or 0), ("Responses", lambda c: _conv_value(c, "responses") or 0)]),
        detail=True)
    rep.section("Paths", st.bullets(summary.artifacts or [], max_items=None), detail=True)
    rep.section("Capture", st.kv([("Total packets", st.count(summary.total_packets)),
                                  ("GIDs", "; ".join(f"{c.ip}: {', '.join(str(g) for g in sorted(c.gids))}"
                                                     for c in summary.clients if getattr(c, "gids", None)))]), detail=True)

    if not st.material(findings):
        busiest = next(iter(sorted(summary.clients, key=lambda c: -calls[c.ip])), None)
        if busiest is not None:
            rep.chain(
                (f"--hostdetails -ip {busiest.ip}", "the client behind the file activity"),
                (f"--timeline -ip {busiest.ip}", "what it did around it"),
                ("--files", "the files moved, beside the other protocols'"),
            )
    return rep.render()
