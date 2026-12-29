"""Who tried to log on where, and whether that was guessing: one scale and one
wording for the reports of the services people log on to (FTP, Telnet, SSH, RDP,
VNC). ``--creds`` lists the passwords themselves; none is written out here."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence

from .utils import plural, some

GUESSES = 10  # passwords for one account, as in :mod:`.creds` and :mod:`.ot_acts`
ACCOUNTS = 5  # that were refused


@dataclass(frozen=True)
class Try:
    client: str
    server: str
    accepted: Optional[bool]  # None: the capture has no answer
    account: Optional[str] = None  # None: not to be seen
    secret: Optional[str] = None  # None: not to be seen
    packet: int = 0
    ts: Optional[float] = None


def _kind(tries: Sequence[Try]) -> tuple[str, str]:
    """What the tries of one client amount to, with its technique; empty for a
    mistyped password, or for a job with an old one that it sends over and
    over."""
    vain = [one for one in tries if not one.accepted]
    refused = {one.account for one in vain if one.accepted is False and one.account}
    seen = all(one.secret is not None for one in vain)
    pairs = Counter(one.account for one in ({(v.account, v.secret): v for v in vain}.values() if seen else vain))
    if max(pairs.values(), default=0) >= GUESSES and any(one.accepted is False for one in vain):
        return "guessing", "T1110.001"
    if len(refused) >= ACCOUNTS:
        own = {one.secret for one in vain}
        if seen and len(own) >= len(refused) and max(pairs.values()) == 1:
            return "stuffing", "T1110.004"
        return "spraying", "T1110.003"
    if seen and len({one.server for one in vain if one.accepted is False}) >= ACCOUNTS:
        return "spraying", "T1110.003"
    return "", ""


def tally(tries: Iterable[Try]) -> str:
    """"30 refused", "9 refused, 1 accepted, 2 without an answer"."""
    count = Counter(one.accepted for one in tries)
    return ", ".join(f"{count[key]:,} {word}" for key, word in ((False, "refused"), (True, "accepted"), (None, "without an answer")) if count[key])


def guessing_findings(protocol: str, tries: Iterable[Try], unit: str = "logon", how: str = "") -> List[dict]:
    """A finding for each client that guesses. ``unit`` is what was counted,
    ``how`` says where the answers were read from, when not in clear text."""
    clients: dict[str, List[Try]] = {}
    for one in tries:
        clients.setdefault(one.client, []).append(one)
    out: List[dict] = []
    for client, own in clients.items():
        servers = {one.server for one in own}
        by_server = {server: [one for one in own if one.server == server] for server in servers}
        guessed = {server for server, there in by_server.items() if _kind(there)[0]}
        kind, attack = _kind(own) if not guessed or len(guessed) > 1 else _kind(by_server[next(iter(guessed))])
        if not kind:
            continue
        there = [one for one in own if not guessed or one.server in guessed]
        since = min((one.packet for one in there if one.accepted is False), default=0)
        won = [one for one in there if one.accepted and one.packet >= since]
        accounts = Counter(one.account for one in there if one.account)
        secrets = {one.secret for one in there if one.secret is not None}
        text = plural(len(there), unit)
        if len(secrets) > 1:
            text += f" with {len(secrets):,} different passwords"
        if accounts:
            text += f" as {next(iter(accounts))}" if len(accounts) == 1 else f" as {len(accounts):,} accounts ({some(accounts, 4)})"
        reached = Counter(one.server for one in there)
        if len(reached) > 1:
            text += f" at {len(reached):,} servers"
        text += f": {tally(there)}" + (f", {how}" if how else "")
        named = list(dict.fromkeys(one.account for one in won if one.account))
        if named:
            text += f"; let in as {some(named)}"
        times = [one.ts for one in there if one.ts is not None]
        title = f"{protocol} credential stuffing" if kind == "stuffing" else f"{protocol} password {kind}"
        found: dict = {
            "severity": "critical" if won else "high", "src": client, "dst": reached.most_common(1)[0][0], "attack": attack, "details": text,
            "summary": title + (", one accepted" if len(won) == 1 else ", several accepted" if won else ""),
            "ts": min(times, default=None), "packet": min((one.packet for one in there if one.packet), default=0),
            "evidence": [f"first in packet {min((one.packet for one in there if one.packet), default=0):,}"]
            + [f"accepted in packet {one.packet:,}" + (f" as {one.account}" if one.account else "") for one in won[:4] if one.packet],
        }
        if len(reached) > 1:
            found["top_destinations"] = reached.most_common(8)
        out.append(found)
    return sorted(out, key=lambda item: item["ts"] or 0.0)
