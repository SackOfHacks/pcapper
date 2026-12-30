"""Sessions of Meterpreter, the remote control program of the Metasploit
Framework.

Each of its packets begins with a key of four bytes, none of them 0 or 255, and
is XORed with it from there on: 16 bytes that number the session, the kind of
encryption (0 to 2), the length from this field on, and whether it asks or
answers. Over HTTP a body is one packet. (The framework's
lib/rex/post/meterpreter/packet.rb and packet_dispatcher.rb, as of 2026.)
Three fields that fit are no coincidence, so one packet proves a session,
whatever its content, which is encrypted."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any, Optional

from .utils import format_bytes_as_mb as size_of
from .utils import format_duration, is_public_ip, plural

if TYPE_CHECKING:
    from .data_flows import DataTalk

NAME = "Meterpreter"
SESSION = "Meterpreter session"
_BEFORE_LENGTH, _HEADER = 24, 32
_ASKS, _ANSWERS = frozenset({0, 2, 10}), frozenset({1, 11})


def answers(data: bytes) -> Optional[bool]:
    """Whether ``data`` is a packet that answers a command (True) or one that
    gives it (False); None if it is no packet of Meterpreter's. The controlled
    side gives some as well, with what a program there wrote: only an answer
    tells who obeys."""
    if len(data) < _HEADER:
        return None
    key = int.from_bytes(data[:4], "big")
    if int.from_bytes(data[24:28], "big") ^ key != len(data) - _BEFORE_LENGTH:
        return None
    sealed, kind = int.from_bytes(data[20:24], "big") ^ key, int.from_bytes(data[28:32], "big") ^ key
    if sealed > 2 or kind not in _ASKS | _ANSWERS or any(byte in (0, 255) for byte in data[:4]):
        return None
    return kind in _ANSWERS


def sessions(talks: Iterable[DataTalk], requests: Iterable[Any]) -> Iterator[dict[str, object]]:
    """A finding for each two hosts with a session: over TCP, or in what the
    web ``requests`` post."""
    found: dict[tuple[str, str, str], list[tuple[int, Optional[float], Optional[float], int, int]]] = defaultdict(list)
    for talk in talks:
        if talk.says == NAME:
            obeys, orders = (talk.client, talk.server) if talk.obeys else (talk.server, talk.client)
            out, back = (talk.sent, talk.received) if talk.obeys else (talk.received, talk.sent)
            port = talk.port if talk.start is not None else min(talk.port, talk.client_port)  # who dialled isn't in the capture
            found[obeys, orders, f"TCP/{port}"].append((talk.packet, talk.first, talk.last, out, back))
    for item in requests:
        if item.method == "POST" and answers(item.body.encode("latin-1", "replace")) is not None:
            found[item.src_ip, item.dst_ip, f"HTTP on port {item.dst_port}"].append((item.packet_number, item.ts, item.ts, len(item.body), 0))
    for (obeys, orders, way), seen in found.items():
        first = min(seen)
        begins, ends = ([ts for ts in times if ts is not None] for times in zip(*((row[1], row[2]) for row in seen)))
        out, back = sum(row[3] for row in seen), sum(row[4] for row in seen)
        lasted = f" in {format_duration(max(ends) - min(begins))}" if begins and ends and max(ends) > min(begins) else ""
        yield {
            "severity": "critical", "summary": SESSION, "src": obeys, "dst": orders, "ts": min(begins, default=None), "packet": first[0],
            "attack": "T1071.001" if way.startswith("HTTP") else "T1095",
            "details": f"{obeys} obeys {orders} over {way}; {size_of(out)} from it" + (f", {size_of(back)} to it" if back else "") + lasted
                       + ("; the one in control is outside" if is_public_ip(orders) and not is_public_ip(obeys) else ""),
            "evidence": [f"packet {row[0]:,}: key, length and kind of a packet fit" for row in sorted(seen)[:8]]
                        + ([f"{plural(len(seen), 'connection' if way.startswith('TCP') else 'request')} in all"] if len(seen) > 1 else [])}
